#!/usr/bin/env python3
"""In-container Linux/HAOS OTA applier: atomic rootfs swap without Docker socket.

Watches `external/ota-apply.request` written by `ot/miio_spec_responder.py`
(or `ot/centralctl_peer.py`) after official `miio_ota.sh` verifies the Xiaomi
signature on `/data/ota_package.tar.xz`.

Reuses `ot/apple_ota_apply.py`'s hardened OCI `.tar.xz` flattener to unpack
into `<rootfs>.next`, patches missing `#!/bin/sh` shebangs on `/usr/bin/*.sh`,
and atomically swaps `<rootfs>` -> `<rootfs>.prev` and `<rootfs>.next` ->
`<rootfs>`, then signals the supervisor to exit cleanly so Docker / HAOS
Supervisor restarts into the updated `central_software_pack`.
"""
from __future__ import annotations

import os
import shutil
import struct
import sys
import tarfile
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "ot", ROOT / "lib", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import apple_ota_apply  # noqa: E402
import ota_apply  # noqa: E402
from loglimit import write_line  # noqa: E402

USAGE = """usage: linux_ota_apply.py   (takes no arguments)
In-container Linux/HAOS OTA watcher for external/ota-apply.request."""
_HELP_WORDS = ("-h", "--help", "help")
_POLL_S = 2.0
_FAIL_BACKOFF_S = 15.0
_MAX_SHEBANG_HEAD = 64
_MAX_ELF_BYTES = 8 * 1024 * 1024


def _read_file_capped(path: Path, max_bytes: int = _MAX_ELF_BYTES) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return b""
    chunks: list[bytes] = []
    total = 0
    try:
        while total < max_bytes:
            chunk = os.read(fd, min(65536, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        return b""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return b"".join(chunks)


def _elf32_needed(path: Path) -> list[str]:
    """Return DT_NEEDED shared-library names from a 32-bit little-endian ELF."""
    data = _read_file_capped(path)
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] != 1:
        return []
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 46)
    if e_shentsize < 40 or e_shoff + e_shentsize * e_shnum > len(data):
        return []
    dyn_off = dyn_size = dyn_link = 0
    secs: list[tuple[int, int, int, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type, _, _, sh_offset, sh_size, sh_link = struct.unpack_from("<IIIIII", data, off + 4)
        secs.append((sh_type, sh_offset, sh_size, sh_link))
        if sh_type == 6:  # SHT_DYNAMIC
            dyn_off, dyn_size, dyn_link = sh_offset, sh_size, sh_link
    if not dyn_off or dyn_link >= len(secs):
        return []
    _, str_off, str_size, _ = secs[dyn_link]
    if str_off + str_size > len(data) or dyn_off + dyn_size > len(data):
        return []
    strtab = data[str_off : str_off + str_size]
    out: list[str] = []
    for pos in range(dyn_off, dyn_off + dyn_size, 8):
        if pos + 8 > len(data):
            break
        tag, val = struct.unpack_from("<II", data, pos)
        if tag == 0:
            break
        if tag == 1:  # DT_NEEDED
            end = strtab.find(b"\x00", val)
            if end > val:
                out.append(strtab[val:end].decode("ascii", "ignore"))
    return out


def prune_miot_rootfs(rootfs: Path) -> int:
    """Prune vendor `central_software_pack` rootfs to exact `miio_ota` + `busybox` deps.

    Only acts when both `usr/bin/miio_ota` and `usr/bin/busybox` are present
    (so minimal/synthetic test trees remain untouched). Drops unused services
    and libraries (~41 MB saved, ~8 MB remaining) while keeping full OTA support.
    """
    miio_ota = rootfs / "usr" / "bin" / "miio_ota"
    busybox = rootfs / "usr" / "bin" / "busybox"
    if not (miio_ota.is_file() and busybox.is_file()):
        return 0

    keep_bins = {
        "busybox",
        "miio_ota",
        "miio_ota.sh",
        "miio_ota_on_online.sh",
        "miio_ota_post_script.sh",
    }
    queue: list[Path] = [
        miio_ota,
        busybox,
        rootfs / "usr" / "lib" / "libnss_dns.so.2",
        rootfs / "usr" / "lib" / "libnss_files.so.2",
        rootfs / "usr" / "lib" / "libresolv.so.2",
        rootfs / "usr" / "lib" / "ld-linux-armhf.so.3",
    ]
    keep_libs: set[str] = set()
    seen: set[Path] = set()
    while queue:
        cur = queue.pop()
        if not cur.exists() and not cur.is_symlink():
            continue
        keep_libs.add(cur.name)
        try:
            real = cur.resolve()
        except OSError:
            continue
        keep_libs.add(real.name)
        if real in seen:
            continue
        seen.add(real)
        for dep in _elf32_needed(real):
            keep_libs.add(dep)
            for ld in (rootfs / "usr" / "lib", rootfs / "lib"):
                cand = ld / dep
                if cand.exists() or cand.is_symlink():
                    queue.append(cand)
                    break

    removed = 0
    ub = rootfs / "usr" / "bin"
    if ub.is_dir():
        for item in ub.iterdir():
            if item.name in keep_bins:
                continue
            if item.is_symlink():
                try:
                    if os.readlink(item).endswith("busybox"):
                        continue
                except OSError:
                    pass
            try:
                if item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)
                else:
                    item.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass

    ul = rootfs / "usr" / "lib"
    if ul.is_dir():
        for item in ul.iterdir():
            if item.name in keep_libs or item.name == "os-release":
                continue
            try:
                if item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)
                else:
                    item.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass

    for rel in ("usr/sbin", "usr/share", "usr/html", "etc/perp", "etc/init.d", "etc/nginx", "etc/mosquitto"):
        p = rootfs / rel
        if p.exists() and not p.is_symlink():
            try:
                shutil.rmtree(p)
                removed += 1
            except OSError:
                pass
    return removed


def log(msg: str) -> None:
    write_line(sys.stderr, f"[linux-ota] {msg}\n")


def _safe_extract_tar(tar_path: Path, dest_dir: Path) -> None:
    """Safely extract a flattened rootfs tar into `dest_dir`, blocking traversal."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    root_real = dest_dir.resolve()
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            name = member.name or ""
            while name.startswith("./"):
                name = name[2:]
            if not name or name == ".":
                continue
            if "\x00" in name or name.startswith("/"):
                raise ValueError(f"unsafe tar path: {member.name!r}")
            parts = Path(name).parts
            if any(p in ("", "..") for p in parts):
                raise ValueError(f"path traversal in tar: {member.name!r}")
            cur = dest_dir
            for part in parts[:-1]:
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError(f"symlink parent in tar: {member.name!r}")
            target = (root_real / name).resolve()
            if target != root_real and root_real not in target.parents:
                raise ValueError(f"target escapes rootfs: {member.name!r}")
            if member.isdev() or member.isfifo():
                continue
            if member.issym():
                link_target = member.linkname or ""
                if "\x00" in link_target:
                    raise ValueError("NUL in symlink target")
            member.name = name
            if hasattr(tarfile, "fully_trusted_filter"):
                tf.extract(member, path=dest_dir, set_attrs=False, filter="fully_trusted")
            else:
                tf.extract(member, path=dest_dir, set_attrs=False)
            if member.isfile() or member.isdir():
                try:
                    os.chmod(dest_dir / name, member.mode & 0o777)
                except OSError:
                    pass


def patch_rootfs_shebangs(rootfs: Path) -> int:
    """Prepend `#!/bin/sh` to executable `usr/bin/*.sh` scripts missing a shebang."""
    bin_dir = rootfs / "usr" / "bin"
    if not bin_dir.is_dir():
        return 0
    patched = 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    for script in sorted(bin_dir.glob("*.sh")):
        if not script.is_file() or script.is_symlink():
            continue
        try:
            st = script.stat()
            if not (st.st_mode & 0o111) or st.st_size > 256 * 1024:
                continue
            fd = os.open(script, flags)
            try:
                head = os.read(fd, _MAX_SHEBANG_HEAD)
                if head.startswith(b"#!"):
                    continue
                rest = os.read(fd, 256 * 1024)
            finally:
                os.close(fd)
            tmp = script.with_name(f".{script.name}.shebang.tmp")
            with open(tmp, "wb") as fp:
                fp.write(b"#!/bin/sh\n" + head + rest)
            os.chmod(tmp, st.st_mode & 0o777)
            os.replace(tmp, script)
            patched += 1
        except OSError:
            continue
    return patched


def apply_package_to_rootfs(pkg_path: Path, rootfs_dir: Path) -> Path:
    """Unpack OCI `.tar.xz` package and atomically swap into `rootfs_dir`."""
    rootfs_dir = rootfs_dir.resolve()
    parent = rootfs_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    next_dir = parent / f"{rootfs_dir.name}.next"
    prev_dir = parent / f"{rootfs_dir.name}.prev"
    if next_dir.exists():
        shutil.rmtree(next_dir)

    with tempfile.TemporaryDirectory(prefix=".xh-ota-stage-", dir=str(parent)) as stage:
        flat_tar = Path(stage) / "rootfs.tar"
        apple_ota_apply.extract_rootfs_tar(pkg_path, flat_tar)
        _safe_extract_tar(flat_tar, next_dir)

    prune_miot_rootfs(next_dir)
    patch_rootfs_shebangs(next_dir)

    if prev_dir.exists():
        shutil.rmtree(prev_dir)
    if rootfs_dir.exists():
        os.replace(rootfs_dir, prev_dir)
    os.replace(next_dir, rootfs_dir)
    return rootfs_dir


def _resolve_data_package(pkg_field: str, data_root: Path) -> Path | None:
    """Map `/data/<rel>` strictly onto a regular non-symlink file under `data_root`."""
    raw = (pkg_field or "").strip()
    if not raw.startswith("/data/") or "\x00" in raw:
        return None
    rel = raw[len("/data/") :]
    if not rel:
        return None
    parts = Path(rel).parts
    if any(p in ("", ".", "..") for p in parts):
        return None
    base = data_root.resolve()
    cand = base.joinpath(*parts)
    try:
        st = cand.lstat()
    except OSError:
        return None
    import stat as _stat

    if not _stat.S_ISREG(st.st_mode):
        return None
    resolved = cand.resolve()
    if resolved != base and base not in resolved.parents:
        return None
    return resolved


def process_once(
    data_root: Path,
    rootfs_dir: Path,
    external_dir: Path | None = None,
) -> str:
    """Process one pending `ota-apply.request` if present.

    Returns `'none'`, `'applied'`, or `'failed'`.
    """
    ext = external_dir if external_dir is not None else (data_root / "external")
    req_path = ext / "ota-apply.request"
    if not req_path.exists() and not req_path.is_symlink():
        return "none"

    req_obj = ota_apply.read_request(req_path)
    if req_obj is None:
        log("invalid or unreadable ota-apply.request; removing")
        try:
            req_path.unlink()
        except OSError:
            pass
        return "failed"

    pkg_field = req_obj.get("package")
    if not isinstance(pkg_field, str) or not pkg_field.strip():
        log("ota-apply.request missing package string")
        return "failed"

    pkg_host = _resolve_data_package(pkg_field, data_root)
    if pkg_host is None:
        log(f"refused or missing OTA package: {pkg_field!r}")
        return "failed"

    try:
        log(f"applying {pkg_host.name} into {rootfs_dir}")
        apply_package_to_rootfs(pkg_host, rootfs_dir)
        try:
            req_path.unlink()
        except OSError:
            pass
        log("OTA rootfs updated successfully")
        return "applied"
    except Exception as exc:  # noqa: BLE001
        log(f"OTA apply failed: {type(exc).__name__}: {exc}")
        return "failed"


def watch_forever(
    stop: threading.Event,
    data_root: Path,
    rootfs_dir: Path,
    external_dir: Path | None = None,
    on_applied=None,
) -> None:
    ext = external_dir if external_dir is not None else (data_root / "external")
    req = ext / "ota-apply.request"
    log(f"watching {req} -> {rootfs_dir}")
    while not stop.is_set():
        status = "none"
        if req.exists() or req.is_symlink():
            status = process_once(data_root, rootfs_dir, ext)
            if status == "applied":
                if callable(on_applied):
                    on_applied()
                else:
                    stop.set()
                return
        stop.wait(_FAIL_BACKOFF_S if status == "failed" else _POLL_S)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"linux_ota_apply.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2
    data_root = Path((os.environ.get("XH_DATA_DIR") or "/data").strip() or "/data")
    rootfs_dir = Path((os.environ.get("XH_MIOT_ROOTFS") or str(data_root / "miot_rootfs")).strip())
    ext_raw = (os.environ.get("EXTERNAL_DIR") or "").strip()
    ext_dir = Path(ext_raw) if ext_raw else (data_root / "external")
    stop = threading.Event()
    watch_forever(stop, data_root, rootfs_dir, ext_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
