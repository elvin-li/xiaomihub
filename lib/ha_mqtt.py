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
import ssl
import stat
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Callable

_FILE_ROOT = Path(__file__).resolve().parents[1]
_LIB = Path(__file__).resolve().parent
for _p in (_FILE_ROOT, _LIB):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402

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
    override = (os.environ.get("XH_HA_MQTT_CONFIG_PATH") or "").strip()
    if override:
        return Path(override)
    data_dir = (os.environ.get("XH_DATA_DIR") or "").strip()
    if data_dir:
        return Path(data_dir) / "local" / "ha-mqtt.json"
    return repo_root() / "data" / "local" / "ha-mqtt.json"


_DEVINFO_CACHE_LOCK = threading.Lock()
_DEVINFO_CACHE_KEY: tuple[str, int, int] | None = None
_DEVINFO_CACHE_DATA: dict[str, dict[str, object]] = {}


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


def load_bt_mesh_cache(
    db_path: Path | None = None,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Read cached BLE Mesh nodes and format rules from bt_service_rpc.db (read-only)."""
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
        import sqlite3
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
    return mesh_devs, fmt_rules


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


def load_devinfo_catalog(
    db_path: Path | None = None,
) -> tuple[tuple[int, int] | None, dict[str, dict[str, object]]]:
    """Read non-secret device metadata (name, room, model, pdid, urn, connect_type, online) from devInfo.db."""
    global _DEVINFO_CACHE_KEY, _DEVINFO_CACHE_DATA
    path = db_path if db_path is not None else devinfo_db_path()
    if path is None:
        return None, {}
    try:
        st = os.lstat(path)
    except OSError:
        return None, {}
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None, {}
    stat_sig = (int(st.st_mtime_ns), int(st.st_size))
    cache_key = (str(path), stat_sig[0], stat_sig[1])
    with _DEVINFO_CACHE_LOCK:
        if _DEVINFO_CACHE_KEY == cache_key:
            return stat_sig, dict(_DEVINFO_CACHE_DATA)
    try:
        import sqlite3
    except ImportError:
        return None, {}
    uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
    out: dict[str, dict[str, object]] = {}
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=0.5)
        try:
            rows = conn.execute(
                "SELECT did, dev_name, room_name, model, pdid, urn, connect_type, online "
                "FROM device_v4 LIMIT 2048"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return None, {}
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
    with _DEVINFO_CACHE_LOCK:
        _DEVINFO_CACHE_KEY = cache_key
        _DEVINFO_CACHE_DATA = out
    return stat_sig, dict(out)


def get_devinfo_entry(did: str) -> dict[str, object] | None:
    if not did:
        return None
    _st, cat = load_devinfo_catalog()
    return cat.get(did)


def _clean_text(val: object, max_len: int) -> str:
    if not isinstance(val, str):
        return ""
    return _CTRL_RE.sub("", val).strip()[:max_len]


def _parse_bool(val: object) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        t = val.strip().lower()
        if t in _TRUE_FLAGS:
            return True
        if t in _FALSE_FLAGS:
            return False
    return None


def _read_json_capped(path: Path, max_bytes: int = _MAX_FILE_BYTES) -> dict | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        raw = os.read(fd, max_bytes + 1)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if not raw or len(raw) > max_bytes:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _atomic_write_0600(path: Path, payload: dict) -> None:
    if path.is_symlink():
        raise OSError(f"refusing to write symlink: {path.name}")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError("short write")
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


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


def load_raw_config() -> dict:
    base = default_config()
    raw = _read_json_capped(config_path())
    if raw is None:
        return base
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
    return {
        "enabled": bool(en) if en is not None else False,
        "host": host,
        "port": port,
        "tls": bool(tls) if tls is not None else False,
        "username": user,
        "password": pwd,
        "discovery_prefix": disc,
        "topic_prefix": tpref,
    }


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
        if h and (h.startswith("-") or not _HOST_RE.fullmatch(h)):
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


def node_id_for_did(did: str) -> str:
    """Deterministic anonymized Home Assistant node ID (`xh_<10-hex>`) from DID."""
    digest = hashlib.sha1(did.strip().encode("utf-8")).hexdigest()[:10]
    return f"xh_{digest}"


# Standard Xiaomi MiBeacon v2-v5 + MIoT BLE Object EID decoder
# Returns list of `(key, value, component, discovery_meta)` tuples.
_BUTTON_NAMES = {0: "single", 1: "double", 2: "long", 3: "triple"}


def decode_mibeacon_eid(eid: int, edata: bytes) -> list[tuple[str, object, str, dict]]:
    """Decode raw Xiaomi `(eid, edata)` into Home Assistant entity state + discovery meta."""
    out: list[tuple[str, object, str, dict]] = []
    n = len(edata)
    if eid == 0x1004 and n >= 2:
        temp = round(struct.unpack_from("<h", edata, 0)[0] / 10.0, 1)
        out.append(("temperature", temp, "sensor", {"device_class": "temperature", "unit_of_measurement": "°C", "state_class": "measurement"}))
    elif eid == 0x4C01 and n >= 4:
        temp = round(struct.unpack_from("<f", edata, 0)[0], 1)
        if -60.0 <= temp <= 125.0:
            out.append(("temperature", temp, "sensor", {"device_class": "temperature", "unit_of_measurement": "°C", "state_class": "measurement"}))
    elif eid == 0x1006 and n >= 2:
        hum = round(struct.unpack_from("<H", edata, 0)[0] / 10.0, 1)
        out.append(("humidity", hum, "sensor", {"device_class": "humidity", "unit_of_measurement": "%", "state_class": "measurement"}))
    elif eid == 0x4C02 and n in (1, 4):
        hum = float(edata[0]) if n == 1 else round(struct.unpack_from("<f", edata, 0)[0], 1)
        if 0.0 <= hum <= 100.0:
            out.append(("humidity", hum, "sensor", {"device_class": "humidity", "unit_of_measurement": "%", "state_class": "measurement"}))
    elif eid == 0x100D and n >= 4:
        temp, hum_raw = struct.unpack_from("<hH", edata, 0)
        out.append(("temperature", round(temp / 10.0, 1), "sensor", {"device_class": "temperature", "unit_of_measurement": "°C", "state_class": "measurement"}))
        out.append(("humidity", round(hum_raw / 10.0, 1), "sensor", {"device_class": "humidity", "unit_of_measurement": "%", "state_class": "measurement"}))
    elif eid in (0x100A, 0x4803) and n >= 1:
        bat = min(100, max(0, int(edata[0])))
        out.append(("battery", bat, "sensor", {"device_class": "battery", "unit_of_measurement": "%", "state_class": "measurement"}))
    elif eid == 0x1007 and n >= 3:
        lux = int.from_bytes(edata[:3], "little")
        out.append(("illuminance", lux, "sensor", {"device_class": "illuminance", "unit_of_measurement": "lx", "state_class": "measurement"}))
    elif eid == 0x4807 and n >= 4:
        lux_f = round(struct.unpack_from("<f", edata, 0)[0], 1)
        if 0.0 <= lux_f <= 200000.0:
            out.append(("illuminance", lux_f, "sensor", {"device_class": "illuminance", "unit_of_measurement": "lx", "state_class": "measurement"}))
    elif eid == 0x1019 and n >= 1:
        # 0 = open, 1 = closed, 2 = timeout-open
        is_open = edata[0] != 1
        out.append(("opening", "ON" if is_open else "OFF", "binary_sensor", {"device_class": "door"}))
    elif eid in (0x000F, 0x100F, 0x4A01, 0x4A08) and n >= 1:
        occ = edata[0] != 0
        out.append(("occupancy", "ON" if occ else "OFF", "binary_sensor", {"device_class": "occupancy"}))
        if eid in (0x000F, 0x100F) and n >= 3:
            lux = int.from_bytes(edata[:3], "little") if eid == 0x000F else int.from_bytes(edata[1:4], "little") if n >= 4 else None
            if lux is not None:
                out.append(("illuminance", lux, "sensor", {"device_class": "illuminance", "unit_of_measurement": "lx", "state_class": "measurement"}))
    elif eid == 0x1017 and n >= 4:
        idle_s = struct.unpack_from("<I", edata, 0)[0]
        out.append(("no_motion_seconds", idle_s, "sensor", {"unit_of_measurement": "s"}))
        if idle_s > 0:
            out.append(("occupancy", "OFF", "binary_sensor", {"device_class": "occupancy"}))
    elif eid in (0x1014, 0x4A12) and n >= 1:
        out.append(("moisture", "ON" if edata[0] != 0 else "OFF", "binary_sensor", {"device_class": "moisture"}))
    elif eid == 0x1015 and n >= 1:
        out.append(("smoke", "ON" if edata[0] != 0 else "OFF", "binary_sensor", {"device_class": "smoke"}))
    elif eid == 0x1001 and n >= 3:
        btn_idx = edata[0]
        btn_type = _BUTTON_NAMES.get(edata[2], f"type_{edata[2]}")
        act = f"button_{btn_idx}_{btn_type}" if btn_idx > 0 else btn_type
        out.append(("action", act, "sensor", {"icon": "mdi:gesture-tap-button"}))
    elif eid in (0x4E01, 0x4E02, 0x4E0C, 0x4E0D, 0x4E0E):
        kind_map = {0x4E01: "single", 0x4E02: "double", 0x4E0C: "single", 0x4E0D: "double", 0x4E0E: "long"}
        suffix = f"_{edata[0]}" if n >= 1 and edata[0] not in (0, 1) else ""
        out.append(("action", f"{kind_map[eid]}{suffix}", "sensor", {"icon": "mdi:gesture-tap-button"}))
    return out


# Minimal MQTT v3.1.1 wire helpers (QoS 0, clean session, LWT, Subscribe)
def _enc_varlen(length: int) -> bytes:
    out = bytearray()
    while True:
        b = length % 128
        length //= 128
        if length > 0:
            b |= 0x80
        out.append(b)
        if length == 0:
            break
    return bytes(out)


def _enc_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def build_mqtt_connect(
    client_id: str,
    *,
    username: str = "",
    password: str = "",
    will_topic: str = "",
    will_payload: bytes = b"offline",
    keepalive: int = _KEEPALIVE_S,
) -> bytes:
    flags = 0x02  # CleanSession
    payload = bytearray(_enc_utf8(client_id))
    if will_topic:
        flags |= 0x04 | 0x20  # Will Flag + Will Retain (QoS 0)
        payload.extend(_enc_utf8(will_topic))
        payload.extend(struct.pack(">H", len(will_payload)) + will_payload)
    if username:
        flags |= 0x80
        payload.extend(_enc_utf8(username))
        if password:
            flags |= 0x40
            pw_bytes = password.encode("utf-8")
            payload.extend(struct.pack(">H", len(pw_bytes)) + pw_bytes)
    var_hdr = b"\x00\x04MQTT\x04" + bytes([flags]) + struct.pack(">H", keepalive)
    body = var_hdr + bytes(payload)
    return b"\x10" + _enc_varlen(len(body)) + body


def build_mqtt_publish(topic: str, payload: bytes, *, retain: bool = False) -> bytes:
    hdr_byte = 0x31 if retain else 0x30
    body = _enc_utf8(topic) + payload
    return bytes([hdr_byte]) + _enc_varlen(len(body)) + body


def build_mqtt_subscribe(packet_id: int, topic_filter: str) -> bytes:
    body = struct.pack(">H", packet_id & 0xFFFF) + _enc_utf8(topic_filter) + b"\x00"
    return b"\x82" + _enc_varlen(len(body)) + body


def _parse_mqtt_packets(buf: bytearray) -> list[tuple[int, int, bytes]]:
    """Extract complete `(pkt_type, flags, body)` frames from `buf` in-place."""
    frames: list[tuple[int, int, bytes]] = []
    while len(buf) >= 2:
        first = buf[0]
        mult = 1
        rem_len = 0
        idx = 1
        complete = True
        while True:
            if idx >= len(buf):
                complete = False
                break
            encoded = buf[idx]
            rem_len += (encoded & 0x7F) * mult
            idx += 1
            if (encoded & 0x80) == 0:
                break
            mult *= 128
            if mult > 128 * 128 * 128:
                buf.clear()
                return frames
        if not complete:
            break
        if rem_len > _MAX_PACKET_BYTES:
            buf.clear()
            return frames
        total = idx + rem_len
        if len(buf) < total:
            break
        body = bytes(buf[idx:total])
        del buf[:total]
        frames.append(((first >> 4) & 0x0F, first & 0x0F, body))
    return frames


class HaMqttBridge:
    """Lazy single-thread Home Assistant MQTT Discovery publisher + Mesh command sink."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cfg = load_raw_config()
        self._queue: collections.deque[tuple[str, bytes, bool]] = collections.deque(maxlen=256)
        self._discovered: set[tuple[str, str]] = set()
        self._node_to_did: dict[str, str] = {}
        self._mesh_cmd_handler: Callable[[dict], bool] | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._wake_r: socket.socket | None = None
        self._wake_w: socket.socket | None = None
        self._connected = False
        self._tx_count = 0
        self._rx_cmds = 0
        self._last_error = ""

    def set_mesh_command_handler(self, handler: Callable[[dict], bool] | None) -> None:
        with self._lock:
            self._mesh_cmd_handler = handler

    def reload_config(self) -> dict:
        cfg = load_raw_config()
        with self._lock:
            prev = self._cfg
            self._cfg = cfg
            want = bool(cfg["enabled"] and cfg["host"] and not _is_offline())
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
            self._stop = threading.Event()
            wr, ww = socket.socketpair()
            wr.setblocking(False)
            ww.setblocking(False)
            self._wake_r, self._wake_w = wr, ww
            self._discovered.clear()
            t = threading.Thread(target=self._worker_loop, args=(self._stop, wr), daemon=True, name="ha-mqtt")
            self._thread = t
            t.start()

    def _wake(self) -> None:
        ww = self._wake_w
        if ww is not None:
            try:
                ww.send(b"\x01")
            except OSError:
                pass

    def stop_worker(self) -> None:
        with self._lock:
            self._stop.set()
            t = self._thread
            wr, ww = self._wake_r, self._wake_w
            self._thread = None
            self._wake_r = None
            self._wake_w = None
            self._connected = False
        if ww is not None:
            try:
                ww.send(b"\x01")
            except OSError:
                pass
        if t is not None and t is not threading.current_thread():
            t.join(timeout=2.5)
        for s in (wr, ww):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    def _enqueue(self, topic: str, payload: dict | str, *, retain: bool = False) -> None:
        raw = (
            payload.encode("utf-8")
            if isinstance(payload, str)
            else json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
        with self._lock:
            self._queue.append((topic, raw, retain))
        self._wake()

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
    ) -> None:
        pair = (node_id, key)
        with self._lock:
            if pair in self._discovered:
                return
            if len(self._discovered) >= 512:
                self._discovered.clear()
            self._discovered.add(pair)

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
        self._enqueue(disc_topic, doc, retain=True)

    def publish_mibeacon(
        self,
        *,
        did: str,
        pdid: int,
        rssi: int,
        objs: list[tuple[int, bytes]],
    ) -> None:
        """Decode and immediately push decrypted MiBeacon sensor/button objects to HA."""
        with self._lock:
            cfg = self._cfg
            enabled = bool(cfg["enabled"] and cfg["host"])
        if not enabled or _is_offline() or not did or not objs:
            return
        self._ensure_worker()
        nid = node_id_for_did(did)
        with self._lock:
            if len(self._node_to_did) < 512 or nid in self._node_to_did:
                self._node_to_did[nid] = did

        state_doc: dict[str, object] = {"rssi": int(rssi)}
        for eid, edata in objs:
            state_doc[f"eid_{eid:04x}"] = edata.hex()
            for key, val, comp, meta in decode_mibeacon_eid(eid, edata):
                state_doc[key] = val
                self._ensure_discovery(cfg=cfg, node_id=nid, pdid=pdid, key=key, component=comp, meta=meta, did=did)

        self._ensure_discovery(
            cfg=cfg,
            node_id=nid,
            pdid=pdid,
            key="rssi",
            component="sensor",
            meta={"device_class": "signal_strength", "unit_of_measurement": "dBm", "state_class": "measurement"},
            did=did,
        )
        self._enqueue(f"{cfg['topic_prefix']}/{nid}/state", state_doc, retain=False)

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
        with self._lock:
            cfg = self._cfg
            enabled = bool(cfg["enabled"] and cfg["host"])
        if not enabled or _is_offline() or not did:
            return
        self._ensure_worker()
        nid = node_id_for_did(did)
        with self._lock:
            if len(self._node_to_did) < 512 or nid in self._node_to_did:
                self._node_to_did[nid] = did

        top_prefix = cfg["topic_prefix"]
        cmd_topic = f"{top_prefix}/mesh/{nid}/set"
        state_doc: dict[str, object] = {"rssi": int(rssi)}
        for p in props:
            siid = p.get("siid")
            piid = p.get("piid")
            val = p.get("value")
            if isinstance(siid, int) and isinstance(piid, int):
                key = f"s{siid}_p{piid}"
                if isinstance(val, bool) and siid == 2 and piid == 1:
                    state_doc["switch"] = "ON" if val else "OFF"
                    self._ensure_discovery(
                        cfg=cfg,
                        node_id=nid,
                        pdid=pdid,
                        key="switch",
                        component="switch",
                        meta={"payload_on": "ON", "payload_off": "OFF"},
                        cmd_topic=cmd_topic,
                        did=did,
                    )
                state_doc[key] = val
                self._ensure_discovery(cfg=cfg, node_id=nid, pdid=pdid, key=key, component="sensor", meta={}, did=did)
        for ev in events or ():
            siid = ev.get("siid")
            eiid = ev.get("eiid")
            if isinstance(siid, int) and isinstance(eiid, int):
                state_doc["event"] = f"s{siid}_e{eiid}"
                self._ensure_discovery(
                    cfg=cfg,
                    node_id=nid,
                    pdid=pdid,
                    key="event",
                    component="sensor",
                    meta={"icon": "mdi:bell-ring-outline"},
                    did=did,
                )
        if len(state_doc) > 1:
            self._enqueue(f"{top_prefix}/{nid}/state", state_doc, retain=False)

    def dispatch_mesh_command(self, cmd: dict) -> tuple[bool, str]:
        """Dispatch a local Home Assistant BLE Mesh control request (`set_properties` / `action`)."""
        if not isinstance(cmd, dict):
            return False, "invalid command object"
        with self._lock:
            handler = self._mesh_cmd_handler
            node_map = dict(self._node_to_did)
        if handler is None:
            return False, "BLE Mesh gateway worker is not active"
        did = str(cmd.get("did") or "").strip()
        node_id = str(cmd.get("node_id") or "").strip()
        if not did and node_id:
            did = node_map.get(node_id, "")
        if not did or not did.isascii() or len(did) > 64:
            return False, "unknown or missing target did / node_id"

        method = str(cmd.get("method") or "set_properties").strip()
        siid = cmd.get("siid", 2)
        piid = cmd.get("piid", 1)
        if method == "action":
            aiid = cmd.get("aiid", 1)
            args = cmd.get("in", [])
            if not (isinstance(siid, int) and isinstance(aiid, int) and isinstance(args, list)):
                return False, "invalid action siid/aiid/in"
            rpc = {"id": int(time.monotonic() * 1000) % 900000 + 100000, "method": "action", "params": {"did": did, "siid": siid, "aiid": aiid, "in": args[:16]}}
        else:
            if "value" not in cmd or not (isinstance(siid, int) and isinstance(piid, int)):
                return False, "invalid set_properties siid/piid/value"
            rpc = {
                "id": int(time.monotonic() * 1000) % 900000 + 100000,
                "method": "set_properties",
                "params": [{"did": did, "siid": siid, "piid": piid, "value": cmd["value"]}],
            }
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
            self.dispatch_mesh_command({"node_id": node_id, "siid": 2, "piid": 1, "value": on_val})
            return
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError):  # JSONDecodeError, and deeply nested input (RecursionError)
            return
        if isinstance(obj, dict):
            obj.setdefault("node_id", node_id)
            self.dispatch_mesh_command(obj)

    def _worker_loop(self, stop: threading.Event, wake_r: socket.socket) -> None:
        try:
            while not stop.is_set():
                if _is_offline():
                    stop.wait(_RECONNECT_S)
                    continue
                with self._lock:
                    cfg = dict(self._cfg)
                if not (cfg["enabled"] and cfg["host"]):
                    return

                sock: socket.socket | None = None
                sel = selectors.DefaultSelector()
                try:
                    raw_sock = socket.create_connection((cfg["host"], cfg["port"]), timeout=6.0)
                    if cfg["tls"]:
                        ctx = ssl.create_default_context()
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                        server_hn = cfg["host"].strip("[]")
                        sock = ctx.wrap_socket(raw_sock, server_hostname=server_hn)
                    else:
                        sock = raw_sock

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
                    head = sock.recv(256)
                    rbuf = bytearray(head)
                    pkts = _parse_mqtt_packets(rbuf)
                    if not pkts or pkts[0][0] != 2 or len(pkts[0][2]) < 2 or pkts[0][2][1] != 0:
                        rc = pkts[0][2][1] if pkts and len(pkts[0][2]) >= 2 else -1
                        raise OSError(f"MQTT CONNACK refused (code={rc})")

                    sock.sendall(build_mqtt_publish(avail_topic, b"online", retain=True))
                    sock.sendall(build_mqtt_subscribe(1, f"{cfg['topic_prefix']}/mesh/+/set"))
                    sock.setblocking(False)
                    sel.register(sock, selectors.EVENT_READ, data="mqtt")
                    sel.register(wake_r, selectors.EVENT_READ, data="wake")

                    with self._lock:
                        self._connected = True
                        self._last_error = ""
                        self._discovered.clear()
                    log(f"connected Home Assistant MQTT broker {cfg['host']}:{cfg['port']} (tls={int(cfg['tls'])})")

                    last_ping = time.monotonic()
                    while not stop.is_set():
                        # Drain outbound queue first
                        while True:
                            with self._lock:
                                item = self._queue.popleft() if self._queue else None
                            if item is None:
                                break
                            t_str, p_bytes, ret = item
                            sock.setblocking(True)
                            sock.settimeout(5.0)
                            sock.sendall(build_mqtt_publish(t_str, p_bytes, retain=ret))
                            sock.setblocking(False)
                            with self._lock:
                                self._tx_count += 1
                            last_ping = time.monotonic()

                        wait_s = max(1.0, _PING_INTERVAL_S - (time.monotonic() - last_ping))
                        events = sel.select(timeout=wait_s)
                        for key, _ in events:
                            if key.data == "wake":
                                try:
                                    wake_r.recv(256)
                                except OSError:
                                    pass
                            elif key.data == "mqtt":
                                chunk = sock.recv(8192)
                                if not chunk:
                                    raise OSError("broker closed connection")
                                rbuf.extend(chunk)
                                if len(rbuf) > _MAX_PACKET_BYTES * 2:
                                    rbuf.clear()
                                    continue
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
                        if now - last_ping >= _PING_INTERVAL_S:
                            sock.setblocking(True)
                            sock.settimeout(5.0)
                            sock.sendall(b"\xc0\x00")  # PINGREQ
                            sock.setblocking(False)
                            last_ping = now
                except OSError as exc:
                    err = _clean_text(f"{type(exc).__name__}: {exc}", _MAX_ERR_LEN)
                    with self._lock:
                        self._connected = False
                        self._last_error = err
                    _bridge_log(f"MQTT session ended ({err}); retrying in {_RECONNECT_S:.0f}s")
                finally:
                    with self._lock:
                        self._connected = False
                    try:
                        sel.close()
                    except Exception:
                        pass
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
                stop.wait(_RECONNECT_S)
        finally:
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
