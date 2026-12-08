"""Runtime configuration and sanitized status store for BLE + BLE Mesh 2.0 Gateway.

Stores UI-managed settings under `<data_root>/local/ble-gateway.json` so the
`:18088/identity` panel can configure both layers live without ever rewriting
`hub.yaml` (read-only single source of truth) and without restarting the
container:

  1. Standard MiBeacon BLE Broadcast Gateway (`enabled`, default **True**):
     Passive 0xFE95 sensor broadcast coverage with zero GATT connections.
  2. Experimental BLE Mesh 2.0 GATT Proxy Bridge (`mesh_enabled`, default **False**):
     Optional SIG GATT Proxy (0x1828) relay verified by `k3(NetKey)`, disabled
     by default so it never occupies a hardware node's single GATT slot unless
     explicitly enabled by the operator on `:18088/identity`.

Precedence:
  1. Explicit `ble-gateway.json` saved from `:18088/identity` (or operator).
  2. Otherwise `enabled=True`, and `mesh_enabled=lanplane.open_gate("ble_mesh")`
     (`False` in public `hub.yaml`).

Security & privacy invariants:
  - Bounded `O_NOFOLLOW` reads only (never unbounded `.read_text()` / `json.load()`).
  - Atomic writes (`mkstemp` + `fsync` + `os.replace`); refuses symlink targets.
  - Status snapshots carry only sanitized integer/boolean counters and short
    control-char-stripped diagnostic text; NEVER NetKey, AppKey, beaconkey,
    MACs, or DIDs.
"""
from __future__ import annotations

import base64
import json
import os
import re
import stat
import sys
import threading
from pathlib import Path

_FILE_ROOT = Path(__file__).resolve().parents[1]
_LIB = Path(__file__).resolve().parent
for _p in (_FILE_ROOT, _LIB):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import lanplane  # noqa: E402
import safeio  # noqa: E402

_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"0", "false", "no", "off"})
_CTRL_RE = re.compile(r'[\x00-\x1f\x7f-\x9f\u2028\u2029]')
_INT_RE = re.compile(r"^-?[0-9]{1,6}$")

_MAX_FILE_BYTES = 16 * 1024
_MAX_ERR_LEN = 160
_MAX_FILTER_LEN = 64
MAX_ESPHOME_PROXIES = 16
GATEWAY_MODES = ("auto", "central_slave", "parallel")

DEFAULT_ENABLED = True
DEFAULT_RSSI_MIN = -95
MIN_RSSI_MIN = -120
MAX_RSSI_MIN = -30

DEFAULT_KEEPALIVE_S = 60
MIN_KEEPALIVE_S = 30
MAX_KEEPALIVE_S = 600

DEFAULT_OFFLINE_S = 7200
MIN_OFFLINE_S = 300
MAX_OFFLINE_S = 7200

DEFAULT_MESH_ENABLED = False
DEFAULT_MESH_PROV_ENABLED = False
DEFAULT_MESH_PROXY_RSSI_MIN = -85
MIN_MESH_PROXY_RSSI_MIN = -110
MAX_MESH_PROXY_RSSI_MIN = -30

DEFAULT_MESH_RECONNECT_S = 30
MIN_MESH_RECONNECT_S = 10
MAX_MESH_RECONNECT_S = 300

DEFAULT_OFFLINE_MODE = False
DEFAULT_OFFLINE_STANDALONE_PRIMARY = False
DEFAULT_GEEK_AUTO_LOGIN = False
DEFAULT_GATEWAY_MODE = "auto"
DEFAULT_LOCAL_BLE_ENABLED = True
DEFAULT_ESPHOME_ENABLED = True
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,253}$")


def repo_root() -> Path:
    raw = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    if raw:
        return Path(raw)
    return _FILE_ROOT


def config_path() -> Path:
    return safeio.local_config_path("XH_BLE_CONFIG_PATH", "ble-gateway.json", repo_root())


def gateway_status_path() -> Path:
    override = (os.environ.get("XH_BLE_GW_STATUS_PATH") or "").strip()
    if override:
        return Path(override)
    return config_path().parent / "ble-gateway-status.json"


def scanner_status_path() -> Path:
    return config_path().parent / "ble-scanner-status.json"


def _read_json_capped(path: Path, max_bytes: int = _MAX_FILE_BYTES) -> dict | None:
    return safeio.read_json_capped(path, max_bytes=max_bytes)


_CACHE_LOCK = threading.Lock()
_CFG_WRITE_LOCK = threading.Lock()
_CFG_CACHE: tuple[tuple, dict] | None = None
_STATUS_CACHE: tuple[tuple, dict] | None = None
_MEM_GW_STATUS: tuple[str, tuple[int, int, int] | None, dict] | None = None
_LAST_STATUS_BYTES: dict[str, tuple[tuple[int, int, int], bytes]] = {}


def _stat_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return (-1, st.st_mode, 0)
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def _sweep_stale_tmp(parent: Path) -> None:
    safeio.sweep_stale_tmp(parent, ".", suffix=".tmp", max_age_s=3600.0)


def _atomic_write_json(path: Path, payload: dict, *, sync: bool = True, mode: int | None = None) -> None:
    if path.is_symlink():
        raise OSError(f"refusing to write symlink: {path.name}")
    data = (json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    if not sync:
        key = str(path)
        sig = _stat_sig(path)
        with _CACHE_LOCK:
            prev = _LAST_STATUS_BYTES.get(key)
            if sig is not None and prev is not None and prev[0] == sig and prev[1] == data:
                return
    else:
        _sweep_stale_tmp(path.parent)
    safeio.atomic_write_bytes(path, data, mode=mode, sync=sync)
    if not sync:
        new_sig = _stat_sig(path)
        if new_sig is not None:
            with _CACHE_LOCK:
                if len(_LAST_STATUS_BYTES) >= 16 and str(path) not in _LAST_STATUS_BYTES:
                    _LAST_STATUS_BYTES.clear()
                _LAST_STATUS_BYTES[str(path)] = (new_sig, data)


def _parse_bool(val: object) -> bool | None:
    return safeio.parse_bool(val, true_flags=_TRUE_FLAGS, false_flags=_FALSE_FLAGS)


def _parse_int_in_range(val: object, lo: int, hi: int) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        num = val
    elif isinstance(val, str):
        text = val.strip()
        if not _INT_RE.fullmatch(text):
            return None
        num = int(text)
    else:
        return None
    if lo <= num <= hi:
        return num
    return None


def _clean_text(text: object, max_len: int) -> str:
    if not isinstance(text, str):
        return ""
    return _CTRL_RE.sub("", text).strip()[:max_len]


def _normalize_gateway_mode(val: object) -> str | None:
    if not isinstance(val, str):
        return None
    mode = _CTRL_RE.sub("", val).strip().lower()
    return mode if mode in GATEWAY_MODES else None


def _validate_noise_psk(raw: object) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError("invalid noise_psk: expected string")
    text = _CTRL_RE.sub("", raw).strip()
    if not text:
        return ""
    if text == "***":
        return "***"
    try:
        dec = base64.b64decode(text, validate=True)
    except Exception as exc:
        raise ValueError("invalid noise_psk: must be 32-byte base64") from exc
    if len(dec) != 32:
        raise ValueError("invalid noise_psk: must decode to 32 bytes")
    return text


def _normalize_proxy_entry(item: dict, prev_psks: dict[tuple[str, int], str]) -> dict | None:
    host = _CTRL_RE.sub("", str(item.get("host") or "")).strip()
    if not host or not _SAFE_HOST_RE.fullmatch(host) or host == "0.0.0.0":
        raise ValueError("invalid esphome proxy host")
    raw_port = item.get("port", 6053)
    port = _parse_int_in_range(raw_port if raw_port not in ("", None) else 6053, 1, 65535)
    if port is None:
        raise ValueError("invalid esphome proxy port: expected 1..65535")
    psk = _validate_noise_psk(item.get("noise_psk", ""))
    if psk == "***":
        psk = prev_psks.get((host, port), "")
    name = _clean_text(item.get("name", ""), 64) or f"{host}:{port}"
    return {"host": host, "port": port, "noise_psk": psk, "name": name}


def _parse_esphome_proxies_text(text: object, prev_psks: dict[tuple[str, int], str]) -> list[dict]:
    if text is None:
        return []
    if not isinstance(text, str):
        raise ValueError("invalid esphome_proxies_text: expected string")
    if len(text) > 4096:
        raise ValueError("invalid esphome_proxies_text: max 4096 chars")
    out: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for raw_line in text.splitlines():
        line = _CTRL_RE.sub("", raw_line).strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",", 2)]
        host_port = parts[0]
        psk_part = parts[1] if len(parts) > 1 else ""
        name_part = parts[2] if len(parts) > 2 else ""
        host = host_port
        port = 6053
        if ":" in host_port and not host_port.startswith("["):
            h_s, p_s = host_port.rsplit(":", 1)
            host = h_s.strip()
            p_val = _parse_int_in_range(p_s, 1, 65535)
            if p_val is None:
                raise ValueError("invalid esphome proxy port in text")
            port = p_val
        entry = _normalize_proxy_entry({"host": host, "port": port, "noise_psk": psk_part, "name": name_part}, prev_psks)
        assert entry is not None
        key = (entry["host"], entry["port"])
        if key not in seen:
            seen.add(key)
            out.append(entry)
            if len(out) >= MAX_ESPHOME_PROXIES:
                break
    return out


def _coerce_stored_proxies(raw: object) -> list[dict]:
    if not isinstance(raw, list):
        return []
    out: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            entry = _normalize_proxy_entry(item, {})
        except ValueError:
            continue
        if entry is None or entry["noise_psk"] == "***":
            continue
        key = (entry["host"], entry["port"])
        if key not in seen:
            seen.add(key)
            out.append(entry)
            if len(out) >= MAX_ESPHOME_PROXIES:
                break
    return out


def _format_masked_proxies_text(proxies: list[dict]) -> str:
    lines: list[str] = []
    for item in proxies:
        host = str(item.get("host") or "").strip()
        port = int(item.get("port") or 6053)
        name = str(item.get("name") or "").strip()
        has_psk = bool(item.get("noise_psk") or item.get("has_psk"))
        hp = f"{host}:{port}" if port != 6053 else host
        if has_psk and name and name != f"{host}:{port}":
            lines.append(f"{hp},***,{name}")
        elif has_psk:
            lines.append(f"{hp},***")
        elif name and name != f"{host}:{port}":
            lines.append(f"{hp},,{name}")
        else:
            lines.append(hp)
    return "\n".join(lines)


def default_config(mesh_gate: bool | None = None) -> dict:
    """Default config: standard BLE enabled (True), Mesh 2.0 disabled (False)."""
    if mesh_gate is None:
        mesh_gate = bool(lanplane.open_gate("ble_mesh"))
    return {
        "enabled": DEFAULT_ENABLED,
        "rssi_min": DEFAULT_RSSI_MIN,
        "keepalive_s": DEFAULT_KEEPALIVE_S,
        "offline_s": DEFAULT_OFFLINE_S,
        "mesh_enabled": bool(mesh_gate),
        "mesh_prov_enabled": DEFAULT_MESH_PROV_ENABLED,
        "mesh_proxy_rssi_min": DEFAULT_MESH_PROXY_RSSI_MIN,
        "mesh_proxy_filter": "",
        "mesh_reconnect_s": DEFAULT_MESH_RECONNECT_S,
        "offline_mode": DEFAULT_OFFLINE_MODE,
        "offline_standalone_primary": DEFAULT_OFFLINE_STANDALONE_PRIMARY,
        "geek_auto_login": DEFAULT_GEEK_AUTO_LOGIN,
        "gateway_mode": DEFAULT_GATEWAY_MODE,
        "local_ble_enabled": DEFAULT_LOCAL_BLE_ENABLED,
        "esphome_enabled": DEFAULT_ESPHOME_ENABLED,
        "esphome_proxies": [],
        "source": "hub.yaml" if mesh_gate else "default",
    }


def load_offline_flags() -> tuple[bool, bool]:
    """Fast path reading only ``offline_mode`` and ``offline_standalone_primary``."""
    cfg = load_config()
    return bool(cfg.get("offline_mode", False)), bool(cfg.get("offline_standalone_primary", False))


def load_config() -> dict:
    """Return effective BLE + Mesh 2.0 config (explicit file > defaults, stat-cached)."""
    global _CFG_CACHE
    cpath = config_path()
    sig = _stat_sig(cpath)
    if sig is None or sig[0] == -1:
        mesh_gate = bool(lanplane.open_gate("ble_mesh"))
        with _CACHE_LOCK:
            cached = _CFG_CACHE
        if cached is not None and cached[0] == str(cpath) and cached[1] is None and cached[3] == mesh_gate:
            return dict(cached[4])
        out = default_config(mesh_gate=mesh_gate)
        with _CACHE_LOCK:
            _CFG_CACHE = (str(cpath), None, False, mesh_gate, dict(out))
        return out
    with _CACHE_LOCK:
        cached = _CFG_CACHE
    if cached is not None and cached[0] == str(cpath) and cached[1] == sig:
        _path, _sig, has_explicit_mesh, mesh_gate_used, out_copy = cached
        if has_explicit_mesh or bool(lanplane.open_gate("ble_mesh")) == mesh_gate_used:
            return dict(out_copy)
    raw = _read_json_capped(cpath)
    if raw is None:
        return default_config()
    enabled = _parse_bool(raw.get("enabled"))
    rssi_min = _parse_int_in_range(raw.get("rssi_min"), MIN_RSSI_MIN, MAX_RSSI_MIN)
    keepalive_s = _parse_int_in_range(raw.get("keepalive_s"), MIN_KEEPALIVE_S, MAX_KEEPALIVE_S)
    offline_s = _parse_int_in_range(raw.get("offline_s"), MIN_OFFLINE_S, MAX_OFFLINE_S)
    mesh_enabled = _parse_bool(raw.get("mesh_enabled"))
    mesh_gate = False if mesh_enabled is not None else bool(lanplane.open_gate("ble_mesh"))
    mesh_prov_enabled = _parse_bool(raw.get("mesh_prov_enabled"))
    mesh_rssi = _parse_int_in_range(
        raw.get("mesh_proxy_rssi_min"), MIN_MESH_PROXY_RSSI_MIN, MAX_MESH_PROXY_RSSI_MIN
    )
    mesh_filter = _clean_text(raw.get("mesh_proxy_filter", ""), _MAX_FILTER_LEN)
    mesh_reconn = _parse_int_in_range(
        raw.get("mesh_reconnect_s"), MIN_MESH_RECONNECT_S, MAX_MESH_RECONNECT_S
    )
    offline_mode = _parse_bool(raw.get("offline_mode"))
    offline_primary = _parse_bool(raw.get("offline_standalone_primary"))
    geek_auto = _parse_bool(raw.get("geek_auto_login"))
    gateway_mode = _normalize_gateway_mode(raw.get("gateway_mode"))
    local_ble_en = _parse_bool(raw.get("local_ble_enabled"))
    esphome_en = _parse_bool(raw.get("esphome_enabled"))
    proxies = _coerce_stored_proxies(raw.get("esphome_proxies"))
    ka = keepalive_s if keepalive_s is not None else DEFAULT_KEEPALIVE_S
    off = offline_s if offline_s is not None else DEFAULT_OFFLINE_S
    if off < ka:
        off = max(ka, DEFAULT_OFFLINE_S)
    out = {
        "enabled": DEFAULT_ENABLED if enabled is None else enabled,
        "rssi_min": DEFAULT_RSSI_MIN if rssi_min is None else rssi_min,
        "keepalive_s": ka,
        "offline_s": off,
        "mesh_enabled": mesh_gate if mesh_enabled is None else mesh_enabled,
        "mesh_prov_enabled": DEFAULT_MESH_PROV_ENABLED if mesh_prov_enabled is None else mesh_prov_enabled,
        "mesh_proxy_rssi_min": DEFAULT_MESH_PROXY_RSSI_MIN if mesh_rssi is None else mesh_rssi,
        "mesh_proxy_filter": mesh_filter,
        "mesh_reconnect_s": DEFAULT_MESH_RECONNECT_S if mesh_reconn is None else mesh_reconn,
        "offline_mode": DEFAULT_OFFLINE_MODE if offline_mode is None else offline_mode,
        "offline_standalone_primary": (
            DEFAULT_OFFLINE_STANDALONE_PRIMARY if offline_primary is None else offline_primary
        ),
        "geek_auto_login": DEFAULT_GEEK_AUTO_LOGIN if geek_auto is None else geek_auto,
        "gateway_mode": DEFAULT_GATEWAY_MODE if gateway_mode is None else gateway_mode,
        "local_ble_enabled": DEFAULT_LOCAL_BLE_ENABLED if local_ble_en is None else local_ble_en,
        "esphome_enabled": DEFAULT_ESPHOME_ENABLED if esphome_en is None else esphome_en,
        "esphome_proxies": proxies,
        "source": "file",
    }
    if sig is not None and sig[0] != -1 and _stat_sig(cpath) == sig:
        with _CACHE_LOCK:
            _CFG_CACHE = (str(cpath), sig, mesh_enabled is not None, mesh_gate, dict(out))
    return out


def validate_config(body: dict, *, base: dict | None = None) -> dict:
    """Validate and merge incoming UI/API BLE + Mesh 2.0 config fields."""
    if not isinstance(body, dict):
        raise ValueError("invalid payload: expected JSON object")
    cur = dict(base) if base is not None else load_config()
    out = {
        "enabled": bool(cur.get("enabled", DEFAULT_ENABLED)),
        "rssi_min": int(cur.get("rssi_min", DEFAULT_RSSI_MIN)),
        "keepalive_s": int(cur.get("keepalive_s", DEFAULT_KEEPALIVE_S)),
        "offline_s": int(cur.get("offline_s", DEFAULT_OFFLINE_S)),
        "mesh_enabled": bool(cur.get("mesh_enabled", DEFAULT_MESH_ENABLED)),
        "mesh_prov_enabled": bool(cur.get("mesh_prov_enabled", DEFAULT_MESH_PROV_ENABLED)),
        "mesh_proxy_rssi_min": int(cur.get("mesh_proxy_rssi_min", DEFAULT_MESH_PROXY_RSSI_MIN)),
        "mesh_proxy_filter": _clean_text(cur.get("mesh_proxy_filter", ""), _MAX_FILTER_LEN),
        "mesh_reconnect_s": int(cur.get("mesh_reconnect_s", DEFAULT_MESH_RECONNECT_S)),
        "offline_mode": bool(cur.get("offline_mode", DEFAULT_OFFLINE_MODE)),
        "offline_standalone_primary": bool(
            cur.get("offline_standalone_primary", DEFAULT_OFFLINE_STANDALONE_PRIMARY)
        ),
        "geek_auto_login": bool(cur.get("geek_auto_login", DEFAULT_GEEK_AUTO_LOGIN)),
        "gateway_mode": _normalize_gateway_mode(cur.get("gateway_mode")) or DEFAULT_GATEWAY_MODE,
        "local_ble_enabled": bool(cur.get("local_ble_enabled", DEFAULT_LOCAL_BLE_ENABLED)),
        "esphome_enabled": bool(cur.get("esphome_enabled", DEFAULT_ESPHOME_ENABLED)),
        "esphome_proxies": _coerce_stored_proxies(cur.get("esphome_proxies")),
    }
    if "enabled" in body:
        parsed_en = _parse_bool(body["enabled"])
        if parsed_en is None:
            raise ValueError("invalid enabled: expected boolean")
        out["enabled"] = parsed_en
    if "rssi_min" in body:
        parsed_rssi = _parse_int_in_range(body["rssi_min"], MIN_RSSI_MIN, MAX_RSSI_MIN)
        if parsed_rssi is None:
            raise ValueError(f"invalid rssi_min: expected integer in {MIN_RSSI_MIN}..{MAX_RSSI_MIN}")
        out["rssi_min"] = parsed_rssi
    if "keepalive_s" in body:
        parsed_ka = _parse_int_in_range(body["keepalive_s"], MIN_KEEPALIVE_S, MAX_KEEPALIVE_S)
        if parsed_ka is None:
            raise ValueError(f"invalid keepalive_s: expected integer in {MIN_KEEPALIVE_S}..{MAX_KEEPALIVE_S}")
        out["keepalive_s"] = parsed_ka
    if "offline_s" in body:
        parsed_off = _parse_int_in_range(body["offline_s"], MIN_OFFLINE_S, MAX_OFFLINE_S)
        if parsed_off is None:
            raise ValueError(f"invalid offline_s: expected integer in {MIN_OFFLINE_S}..{MAX_OFFLINE_S}")
        out["offline_s"] = parsed_off
    if out["offline_s"] < out["keepalive_s"]:
        raise ValueError("invalid offline_s: must be >= keepalive_s")

    if "mesh_enabled" in body:
        parsed_mesh = _parse_bool(body["mesh_enabled"])
        if parsed_mesh is None:
            raise ValueError("invalid mesh_enabled: expected boolean")
        out["mesh_enabled"] = parsed_mesh
    if "mesh_prov_enabled" in body:
        parsed_prov = _parse_bool(body["mesh_prov_enabled"])
        if parsed_prov is None:
            raise ValueError("invalid mesh_prov_enabled: expected boolean")
        out["mesh_prov_enabled"] = parsed_prov
    if "mesh_proxy_rssi_min" in body:
        parsed_mr = _parse_int_in_range(
            body["mesh_proxy_rssi_min"], MIN_MESH_PROXY_RSSI_MIN, MAX_MESH_PROXY_RSSI_MIN
        )
        if parsed_mr is None:
            raise ValueError(
                f"invalid mesh_proxy_rssi_min: expected integer in "
                f"{MIN_MESH_PROXY_RSSI_MIN}..{MAX_MESH_PROXY_RSSI_MIN}"
            )
        out["mesh_proxy_rssi_min"] = parsed_mr
    if "mesh_proxy_filter" in body:
        val = body["mesh_proxy_filter"]
        if val is None:
            out["mesh_proxy_filter"] = ""
        elif isinstance(val, str):
            cleaned = _CTRL_RE.sub("", val).strip()
            if len(cleaned) > _MAX_FILTER_LEN:
                raise ValueError(f"invalid mesh_proxy_filter: max {_MAX_FILTER_LEN} chars")
            out["mesh_proxy_filter"] = cleaned
        else:
            raise ValueError("invalid mesh_proxy_filter: expected string")
    if "mesh_reconnect_s" in body:
        parsed_rec = _parse_int_in_range(
            body["mesh_reconnect_s"], MIN_MESH_RECONNECT_S, MAX_MESH_RECONNECT_S
        )
        if parsed_rec is None:
            raise ValueError(
                f"invalid mesh_reconnect_s: expected integer in "
                f"{MIN_MESH_RECONNECT_S}..{MAX_MESH_RECONNECT_S}"
            )
        out["mesh_reconnect_s"] = parsed_rec
    for opt_key in (
        "offline_mode",
        "offline_standalone_primary",
        "geek_auto_login",
        "local_ble_enabled",
        "esphome_enabled",
    ):
        if opt_key in body:
            parsed_flag = _parse_bool(body[opt_key])
            if parsed_flag is None:
                raise ValueError(f"invalid {opt_key}: expected boolean")
            out[opt_key] = parsed_flag
    if "gateway_mode" in body:
        parsed_gm = _normalize_gateway_mode(body["gateway_mode"])
        if parsed_gm is None:
            raise ValueError(f"invalid gateway_mode: expected one of {GATEWAY_MODES}")
        out["gateway_mode"] = parsed_gm
    prev_psks = {
        (str(p.get("host") or ""), int(p.get("port") or 6053)): str(p.get("noise_psk") or "")
        for p in out["esphome_proxies"]
        if isinstance(p, dict)
    }
    if "esphome_proxies_text" in body:
        out["esphome_proxies"] = _parse_esphome_proxies_text(body["esphome_proxies_text"], prev_psks)
    elif "esphome_proxies" in body:
        raw_list = body["esphome_proxies"]
        if not isinstance(raw_list, list):
            raise ValueError("invalid esphome_proxies: expected list")
        if len(raw_list) > MAX_ESPHOME_PROXIES:
            raise ValueError(f"invalid esphome_proxies: max {MAX_ESPHOME_PROXIES} entries")
        parsed_list: list[dict] = []
        seen_keys: set[tuple[str, int]] = set()
        for item in raw_list:
            if not isinstance(item, dict):
                raise ValueError("invalid esphome_proxies entry: expected object")
            norm = _normalize_proxy_entry(item, prev_psks)
            assert norm is not None
            key = (norm["host"], norm["port"])
            if key not in seen_keys:
                seen_keys.add(key)
                parsed_list.append(norm)
        out["esphome_proxies"] = parsed_list
    return out


def save_config(body: dict) -> dict:
    """Validate and atomically persist BLE + Mesh 2.0 config to `ble-gateway.json`."""
    global _CFG_CACHE
    with _CFG_WRITE_LOCK:
        cpath = config_path()
        cur = load_config()
        clean = validate_config(body, base=cur)
        if cur.get("source") == "file":
            same = all(clean.get(k) == cur.get(k) for k in clean)
            if same and cpath.is_file():
                return cur
        _atomic_write_json(cpath, clean, mode=0o600)
        sig = _stat_sig(cpath)
        clean_out = dict(clean)
        clean_out["source"] = "file"
        mesh_gate = bool(clean_out.get("mesh_enabled", False))
        if sig is not None and sig[0] != -1:
            with _CACHE_LOCK:
                _CFG_CACHE = (str(cpath), sig, "mesh_enabled" in clean, mesh_gate, dict(clean_out))
        else:
            with _CACHE_LOCK:
                _CFG_CACHE = None
        return clean_out


def _safe_nonneg_int(val: object) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        return 0
    return max(0, val)


def _safe_rssi(val: object) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        return 0
    return max(-127, min(0, val))


def write_gateway_status(
    *,
    running: bool,
    connected: bool,
    authed_count: int,
    events_sent: int,
    keepalives_sent: int,
    frames_rx: int,
    last_event_ts: int,
    mesh_active: bool = False,
    mesh_keys_ready: bool = False,
    mesh_proxy_connected: bool = False,
    mesh_proxy_count: int = 0,
    mesh_proxy_rssi: int = 0,
    mesh_dev_count: int = 0,
    mesh_cmds_sent: int = 0,
    mesh_unprov_count: int = 0,
    mesh_prov_active: bool = False,
    mesh_prov_count: int = 0,
    mesh_prov_stage: str = "idle",
    mesh_prov_error: str = "",
    mesh_rx_pdus: int = 0,
    mesh_tx_pdus: int = 0,
    mesh_events_sent: int = 0,
    mesh_error: str = "",
    offline_mode: bool = False,
    mesh_keys_source: str = "",
    gateway_mode_effective: str = "parallel",
    central_bt_connected: bool = False,
    central_bt_role: int = 0,
) -> None:
    """Persist sanitized BLE + Mesh 1.0/2.0 gateway counters (no MACs, DIDs, or keys)."""
    eff_mode = _normalize_gateway_mode(gateway_mode_effective) or "parallel"
    role_val = int(central_bt_role) if not isinstance(central_bt_role, bool) and central_bt_role in (0, 1, 2) else 0
    payload = {
        "running": bool(running),
        "connected": bool(connected),
        "authed_count": _safe_nonneg_int(authed_count),
        "events_sent": _safe_nonneg_int(events_sent),
        "keepalives_sent": _safe_nonneg_int(keepalives_sent),
        "frames_rx": _safe_nonneg_int(frames_rx),
        "last_event_ts": _safe_nonneg_int(last_event_ts),
        "mesh_active": bool(mesh_active),
        "mesh_keys_ready": bool(mesh_keys_ready),
        "mesh_proxy_connected": bool(mesh_proxy_connected),
        "mesh_proxy_count": _safe_nonneg_int(mesh_proxy_count),
        "mesh_proxy_rssi": _safe_rssi(mesh_proxy_rssi),
        "mesh_dev_count": _safe_nonneg_int(mesh_dev_count),
        "mesh_cmds_sent": _safe_nonneg_int(mesh_cmds_sent),
        "mesh_unprov_count": _safe_nonneg_int(mesh_unprov_count),
        "mesh_prov_active": bool(mesh_prov_active),
        "mesh_prov_count": _safe_nonneg_int(mesh_prov_count),
        "mesh_prov_stage": _clean_text(mesh_prov_stage, 32) or "idle",
        "mesh_prov_error": _clean_text(mesh_prov_error, _MAX_ERR_LEN),
        "mesh_rx_pdus": _safe_nonneg_int(mesh_rx_pdus),
        "mesh_tx_pdus": _safe_nonneg_int(mesh_tx_pdus),
        "mesh_events_sent": _safe_nonneg_int(mesh_events_sent),
        "mesh_error": _clean_text(mesh_error, _MAX_ERR_LEN),
        "offline_mode": bool(offline_mode),
        "mesh_keys_source": _clean_text(mesh_keys_source, 32),
        "gateway_mode_effective": eff_mode,
        "central_bt_connected": bool(central_bt_connected),
        "central_bt_role": role_val,
    }
    global _MEM_GW_STATUS
    gpath = gateway_status_path()
    try:
        _atomic_write_json(gpath, payload, sync=False)
    except OSError:
        pass
    gsig = _stat_sig(gpath)
    if gsig is not None and gsig[0] != -1:
        with _CACHE_LOCK:
            _MEM_GW_STATUS = (str(gpath), gsig, dict(payload))


def write_scanner_status(
    *,
    scanning: bool,
    bleak_available: bool,
    frames_tx: int,
    error: str = "",
    proxy_connected: bool = False,
    proxy_count: int = 0,
    proxy_rssi: int = 0,
    esphome_configured: int = 0,
    esphome_connected: int = 0,
    esphome_conflict: int = 0,
    esphome_adv_tx: int = 0,
) -> None:
    """Persist sanitized BLE scanner + GATT Proxy state (no MACs or keys)."""
    payload = {
        "scanning": bool(scanning),
        "bleak_available": bool(bleak_available),
        "frames_tx": _safe_nonneg_int(frames_tx),
        "error": _clean_text(error, _MAX_ERR_LEN),
        "proxy_connected": bool(proxy_connected),
        "proxy_count": _safe_nonneg_int(proxy_count),
        "proxy_rssi": _safe_rssi(proxy_rssi),
        "esphome_configured": _safe_nonneg_int(esphome_configured),
        "esphome_connected": _safe_nonneg_int(esphome_connected),
        "esphome_conflict": _safe_nonneg_int(esphome_conflict),
        "esphome_adv_tx": _safe_nonneg_int(esphome_adv_tx),
    }
    try:
        _atomic_write_json(scanner_status_path(), payload, sync=False)
    except OSError:
        pass


def read_status() -> dict:
    """Read sanitized combined gateway + Mesh 2.0 + scanner status snapshot."""
    global _STATUS_CACHE
    gw_path = gateway_status_path()
    sc_path = scanner_status_path()
    gw_sig = _stat_sig(gw_path)
    sc_sig = _stat_sig(sc_path)
    skey = (str(gw_path), gw_sig, str(sc_path), sc_sig)
    if (gw_sig is None or gw_sig[0] != -1) and (sc_sig is None or sc_sig[0] != -1):
        with _CACHE_LOCK:
            if _STATUS_CACHE is not None and _STATUS_CACHE[0] == skey:
                return dict(_STATUS_CACHE[1])

    gw = None
    if gw_sig is not None and gw_sig[0] != -1:
        with _CACHE_LOCK:
            mem_gw = _MEM_GW_STATUS
        if mem_gw is not None and mem_gw[0] == str(gw_path) and mem_gw[1] == gw_sig:
            gw = mem_gw[2]
        else:
            gw = _read_json_capped(gw_path)
    gw = gw or {}
    sc = (_read_json_capped(sc_path) if (sc_sig is not None and sc_sig[0] != -1) else None) or {}
    mesh_active = bool(gw.get("mesh_active", False))
    proxy_conn = mesh_active and bool(gw.get("mesh_proxy_connected", False) or sc.get("proxy_connected", False))
    proxy_cnt = (
        max(
            _safe_nonneg_int(gw.get("mesh_proxy_count", 0)),
            _safe_nonneg_int(sc.get("proxy_count", 0)),
        )
        if mesh_active
        else 0
    )
    proxy_rssi = (_safe_rssi(gw.get("mesh_proxy_rssi", 0)) or _safe_rssi(sc.get("proxy_rssi", 0))) if mesh_active else 0
    out = {
        "running": bool(gw.get("running", False)),
        "connected": bool(gw.get("connected", False)),
        "authed_count": _safe_nonneg_int(gw.get("authed_count", 0)),
        "events_sent": _safe_nonneg_int(gw.get("events_sent", 0)),
        "keepalives_sent": _safe_nonneg_int(gw.get("keepalives_sent", 0)),
        "frames_rx": _safe_nonneg_int(gw.get("frames_rx", 0)),
        "last_event_ts": _safe_nonneg_int(gw.get("last_event_ts", 0)),
        "mesh_active": mesh_active,
        "mesh_keys_ready": bool(gw.get("mesh_keys_ready", False)),
        "mesh_proxy_connected": proxy_conn,
        "mesh_proxy_count": proxy_cnt,
        "mesh_proxy_rssi": proxy_rssi,
        "mesh_dev_count": _safe_nonneg_int(gw.get("mesh_dev_count", 0)) if mesh_active else 0,
        "mesh_cmds_sent": _safe_nonneg_int(gw.get("mesh_cmds_sent", 0)) if mesh_active else 0,
        "mesh_unprov_count": _safe_nonneg_int(gw.get("mesh_unprov_count", 0)) if bool(gw.get("running", False)) else 0,
        "mesh_prov_active": mesh_active and bool(gw.get("mesh_prov_active", False)),
        "mesh_prov_count": _safe_nonneg_int(gw.get("mesh_prov_count", 0)) if mesh_active else 0,
        "mesh_prov_stage": (_clean_text(gw.get("mesh_prov_stage", "idle"), 32) or "idle") if mesh_active else "idle",
        "mesh_prov_error": _clean_text(gw.get("mesh_prov_error", ""), _MAX_ERR_LEN) if mesh_active else "",
        "mesh_rx_pdus": _safe_nonneg_int(gw.get("mesh_rx_pdus", 0)) if mesh_active else 0,
        "mesh_tx_pdus": _safe_nonneg_int(gw.get("mesh_tx_pdus", 0)) if mesh_active else 0,
        "mesh_events_sent": _safe_nonneg_int(gw.get("mesh_events_sent", 0)) if mesh_active else 0,
        "mesh_error": _clean_text(gw.get("mesh_error", ""), _MAX_ERR_LEN),
        "offline_mode": bool(gw.get("offline_mode", False)),
        "mesh_keys_source": _clean_text(gw.get("mesh_keys_source", ""), 32),
        "gateway_mode_effective": _normalize_gateway_mode(gw.get("gateway_mode_effective")) or "parallel",
        "central_bt_connected": bool(gw.get("central_bt_connected", False)),
        "central_bt_role": (
            int(gw["central_bt_role"])
            if not isinstance(gw.get("central_bt_role"), bool) and gw.get("central_bt_role") in (0, 1, 2)
            else 0
        ),
        "scanner_active": bool(sc.get("scanning", False)),
        "bleak_available": sc.get("bleak_available") if isinstance(sc.get("bleak_available"), bool) else None,
        "scanner_frames_tx": _safe_nonneg_int(sc.get("frames_tx", 0)),
        "scanner_error": _clean_text(sc.get("error", ""), _MAX_ERR_LEN),
        "esphome_configured": _safe_nonneg_int(sc.get("esphome_configured", 0)),
        "esphome_connected": _safe_nonneg_int(sc.get("esphome_connected", 0)),
        "esphome_conflict": _safe_nonneg_int(sc.get("esphome_conflict", 0)),
        "esphome_adv_tx": _safe_nonneg_int(sc.get("esphome_adv_tx", 0)),
    }
    if (
        (gw_sig is None or gw_sig[0] != -1)
        and (sc_sig is None or sc_sig[0] != -1)
        and _stat_sig(gw_path) == gw_sig
        and _stat_sig(sc_path) == sc_sig
    ):
        with _CACHE_LOCK:
            _STATUS_CACHE = (skey, dict(out))
    return out


def public_payload() -> dict:
    """Full JSON response body for `GET /api/ble-gateway` and `POST /api/ble-gateway` (PSK redacted)."""
    cfg = load_config()
    raw_proxies = cfg.get("esphome_proxies") or []
    masked_list = [
        {
            "host": p["host"],
            "port": p["port"],
            "name": p["name"],
            "has_psk": bool(p.get("noise_psk")),
        }
        for p in raw_proxies
        if isinstance(p, dict)
    ]
    cfg["esphome_proxies"] = masked_list
    cfg["esphome_proxies_text"] = _format_masked_proxies_text(masked_list)
    cfg["status"] = read_status()
    return cfg
