"""Offline key store, Xiaomi Cloud QR extractor, OTA helper, and Geek UI passcode bridge.

Submodules are loaded lazily via PEP 562 so importing ``offline`` or ``offline.store``
does not pull ``xiaomi_cloud`` (``urllib.request``, ``http.cookiejar``, ``ssl``, ``email.*``)
into steady-state daemon memory until an interactive QR login is requested.
"""
from __future__ import annotations

import importlib

_ATTR_TO_MOD: dict[str, str] = {
    "request_geek_passcode": "geek_passcode",
    "find_staged_ota": "ota_helper",
    "read_pack_version": "ota_helper",
    "trigger_local_ota": "ota_helper",
    "bt_rpc_db_path": "store",
    "bundle_path": "store",
    "bundle_stat_sig": "store",
    "clear_offline_bundle": "store",
    "import_key_payload": "store",
    "load_bt_rpc_db_full": "store",
    "load_merged_offline_state": "store",
    "load_offline_bundle": "store",
    "load_offline_catalog": "store",
    "persist_learned_ble_devs": "store",
    "persist_learned_ble_prod": "store",
    "persist_learned_mesh_ctl": "store",
    "persist_learned_mesh_devs": "store",
    "persist_learned_mesh_rules": "store",
    "public_offline_summary": "store",
    "save_offline_bundle": "store",
    "RC4": "xiaomi_cloud",
    "decode_png_to_qr_rows": "xiaomi_cloud",
    "poll_qr_and_sync": "xiaomi_cloud",
    "rc4": "xiaomi_cloud",
    "start_qr_login": "xiaomi_cloud",
    "sync_account_keys": "xiaomi_cloud",
}

_SUBMODULES = frozenset({"geek_passcode", "ota_helper", "store", "xiaomi_cloud"})

__all__ = sorted(_ATTR_TO_MOD)


def __getattr__(name: str):
    if name in _SUBMODULES:
        mod = importlib.import_module(f"{__name__}.{name}")
        globals()[name] = mod
        return mod
    sub = _ATTR_TO_MOD.get(name)
    if sub is not None:
        mod = importlib.import_module(f"{__name__}.{sub}")
        val = getattr(mod, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__) | set(_SUBMODULES))
