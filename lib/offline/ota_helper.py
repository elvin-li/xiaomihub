"""Offline & online-compatible OTA helper for central_software_pack."""
from __future__ import annotations

import os
import sys
from pathlib import Path

_FILE_ROOT = Path(__file__).resolve().parents[2]
_LIB = Path(__file__).resolve().parents[1]
_OT = _FILE_ROOT / "ot"
for _p in (_FILE_ROOT, _LIB, _OT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from offline import store
import safeio

_XZ_MAGIC = b"\xfd7zXZ\x00"
_MAX_OTA_BYTES = 256 * 1024 * 1024
_PACK_VER_CACHE: tuple[str, tuple[int, int, int] | None, str] | None = None
_STAGED_XZ_CACHE: dict[str, tuple[tuple[int, int, int] | None, bool]] = {}


def _reg_sig(path: Path) -> tuple[int, int, int] | None:
    sig = store._stat_sig(path)
    return None if sig is None or sig[0] == -1 or sig[2] < 0 else sig


def _rootfs_dir(rootfs: Path | None = None) -> Path:
    if rootfs is not None:
        return rootfs
    raw = (os.environ.get("XH_MIOT_ROOTFS") or "").strip()
    if raw:
        return Path(raw)
    cand = store.data_dir() / "miot_rootfs"
    if cand.is_dir():
        return cand
    return Path("/opt/miot_rootfs")


def _external_dir(external_dir: Path | None = None, *, data_dir: Path | None = None) -> Path:
    if external_dir is not None:
        return external_dir
    raw = (os.environ.get("EXTERNAL_DIR") or "").strip()
    if raw:
        return Path(raw)
    base = data_dir if data_dir is not None else store.data_dir()
    return base / "external"


def read_pack_version(rootfs: Path | None = None) -> str:
    """Read normalized XIAOMI_VERSION from installed central_software_pack rootfs."""
    global _PACK_VER_CACHE
    rfs = _rootfs_dir(rootfs)
    for rel in (("usr", "lib", "os-release"), ("etc", "os-release")):
        rel_path = rfs.joinpath(*rel)
        sig = _reg_sig(rel_path)
        if sig is None:
            continue
        key = str(rel_path)
        cached = _PACK_VER_CACHE
        if cached is not None and cached[0] == key and cached[1] == sig:
            return cached[2]
        raw = safeio.read_bytes_capped(
            rel_path,
            4096,
            follow_symlinks=False,
            nonblock=True,
            truncate=True,
        )
        if not raw:
            continue
        for line in raw.decode("utf-8", "replace").splitlines():
            if line.startswith("XIAOMI_VERSION="):
                ver = line.split("=", 1)[1].strip().strip('"').lstrip("v")
                if ver and all(c.isalnum() or c in "._-" for c in ver):
                    res = ver[:32]
                    if _reg_sig(rel_path) == sig:
                        _PACK_VER_CACHE = (key, sig, res)
                    return res
    return ""


def _is_valid_xz(path: Path) -> bool:
    sig = _reg_sig(path)
    if sig is None or sig[2] < 64:
        return False
    key = str(path)
    cached = _STAGED_XZ_CACHE.get(key)
    if cached is not None and cached[0] == sig:
        return cached[1]
    head = safeio.read_bytes_capped(path, 6, follow_symlinks=False, nonblock=True, truncate=True)
    ok = head == _XZ_MAGIC
    if _reg_sig(path) == sig:
        if len(_STAGED_XZ_CACHE) >= 16:
            _STAGED_XZ_CACHE.clear()
        _STAGED_XZ_CACHE[key] = (sig, ok)
    return ok


def find_staged_ota(
    data_dir: Path | None = None,
    *,
    share_dir: Path | None = None,
) -> Path | None:
    """Return path to staged valid ``ota_package.tar.xz`` in ``data_dir`` or ``/share/xiaomihub``."""
    base = data_dir if data_dir is not None else store.data_dir()
    env_share = (os.environ.get("XH_SHARE_DIR") or "").strip()
    candidates: list[Path] = [base / "ota_package.tar.xz"]
    if share_dir is not None:
        candidates.append(Path(share_dir) / "xiaomihub" / "ota_package.tar.xz")
    elif env_share:
        candidates.append(Path(env_share) / "xiaomihub" / "ota_package.tar.xz")
    default_share = Path("/share") / "xiaomihub" / "ota_package.tar.xz"
    if default_share not in candidates:
        candidates.append(default_share)
    for cand in candidates:
        if _is_valid_xz(cand):
            return cand
    return None


def trigger_local_ota(
    *,
    data_dir: Path | None = None,
    external_dir: Path | None = None,
    rootfs: Path | None = None,
) -> dict:
    """Copy staged ``ota_package.tar.xz`` into data_dir if needed and write ``ota-apply.request``."""
    base = data_dir if data_dir is not None else store.data_dir()
    src = find_staged_ota(base)
    if src is None:
        raise ValueError("未找到待应用的固件包（请将官方 ota_package.tar.xz 放入 /data 或 /share/xiaomihub/）")

    dst_pkg = base / "ota_package.tar.xz"
    if src.resolve() != dst_pkg.resolve():
        safeio.atomic_copy_file(src, dst_pkg, mode=0o600, max_bytes=_MAX_OTA_BYTES, sync=True)

    ext = _external_dir(external_dir, data_dir=base)
    ext.mkdir(parents=True, exist_ok=True)

    import centralctl_peer

    centralctl_peer.write_request("/data/ota_package.tar.xz", dest=ext / "ota-apply.request")
    return {"code": 0, "status": "scheduled", "pack_version": read_pack_version(rootfs)}
