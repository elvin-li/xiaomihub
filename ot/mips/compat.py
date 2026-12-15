"""Shared SHA-256 cached ELF compatibility probes and invalidation for native MIPS daemons."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
from typing import Callable, TypeVar

import safeio

_T = TypeVar("_T")

NATIVE_COMPAT_CACHES: tuple[str, ...] = (
    ".xh_prop_abi.json",
    "miio_prop/.xh_prop_abi.json",
    ".xh_hdsync_compat.json",
    ".xh_central_compat.json",
)


def compat_cache_path(data_dir: Path, cache_name: str) -> Path:
    return data_dir / "local" / cache_name


def invalidate_cache_file(data_dir: Path, cache_name: str) -> bool:
    """Remove a single non-symlink compatibility cache file if present; return True if removed."""
    path = compat_cache_path(data_dir, cache_name)
    try:
        if not path.is_symlink() and path.exists():
            path.unlink(missing_ok=True)
            return True
    except OSError:
        pass
    return False


def invalidate_all_compat_caches(data_dir: Path) -> int:
    """Remove all cached ELF ABI/protocol probe results after an OTA rootfs swap."""
    removed = 0
    for name in NATIVE_COMPAT_CACHES:
        if invalidate_cache_file(data_dir, name):
            removed += 1
    return removed


def probe_cached_elf(
    bin_path: Path,
    data_dir: Path,
    *,
    cache_name: str,
    probe_version: int,
    max_bytes: int,
    cache_max_bytes: int,
    env_var: str,
    default_spec: _T,
    inspect_fn: Callable[[bytes], tuple[bool, _T, str]],
    decode_cache_fn: Callable[[dict], _T],
    encode_cache_fn: Callable[[_T], dict[str, object]],
    label: str,
) -> tuple[bool, _T, str]:
    """Check ELF compatibility with SHA-256 JSON caching and env override support."""
    if not safeio.env_flag(env_var, default=True):
        return False, default_spec, f"disabled by {env_var}"

    if not bin_path.exists() and not bin_path.is_symlink():
        raw_env = (os.environ.get(env_var) or "").strip().lower()
        if raw_env in ("1", "true", "yes", "on"):
            return True, default_spec, "vendor binary absent; forced by env"
        return False, default_spec, "vendor binary absent"

    elf_bytes = safeio.read_bytes_capped(bin_path, max_bytes, follow_symlinks=False)
    if not elf_bytes:
        return False, default_spec, f"unreadable or oversized {label}"

    digest = hashlib.sha256(elf_bytes).hexdigest()
    cache_path = compat_cache_path(data_dir, cache_name)
    raw_cache = safeio.read_bytes_capped(cache_path, cache_max_bytes, follow_symlinks=False)
    if raw_cache:
        with contextlib.suppress(Exception):
            cached = json.loads(raw_cache.decode("utf-8", "replace"))
            if (
                isinstance(cached, dict)
                and cached.get("probe_version") == probe_version
                and cached.get("sha256") == digest
                and isinstance(cached.get("ok"), bool)
            ):
                spec = decode_cache_fn(cached)
                return bool(cached["ok"]), spec, str(cached.get("reason") or "cached")

    ok, spec, reason = inspect_fn(elf_bytes)
    payload: dict[str, object] = {
        "probe_version": probe_version,
        "sha256": digest,
        "ok": ok,
        "reason": reason,
    }
    payload.update(encode_cache_fn(spec))
    with contextlib.suppress(OSError):
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        safeio.atomic_write_json(
            cache_path,
            payload,
            mode=0o600,
            sync=False,
            refuse_symlink=True,
        )
    return ok, spec, reason
