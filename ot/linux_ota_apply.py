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

import json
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
_MAX_BACKOFF_S = 3600.0
# Failed attempts at one request before it is moved to ota-apply.rejected.
_MAX_ATTEMPTS = 5
_REJECTED_NAME = "ota-apply.rejected"
_MAX_MOUNTINFO = 1024 * 1024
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
    """Prune unused vendor bloat & de-shelled binaries from `central_software_pack`.

    Preserves 100% of Xiaomi's official Primary + Secondary central hub services
    (`central_service`, `file_sync_*`, `hotdatasync_*`, `automation_service`,
    `autoLocal_service`, `autoWebConfig_service`, `mosquitto` + `libmosq_central_plugin.so`,
    `miio_ota`, `stunnel`, `rsync`, and all required glibc/SDK shared libraries)
    while removing replaced shells (`perpd`, `sissylog`, `http_service`,
    `monitor_service`, `nginx`) and dead compiler/debug libraries (`libgfortran`,
    `libstdc++`, `libpcap`, `libnl-*`, `libpcre2-*`).
    """
    miio_ota = rootfs / "usr" / "bin" / "miio_ota"
    busybox = rootfs / "usr" / "bin" / "busybox"
    if not (miio_ota.is_file() and busybox.is_file()):
        return 0

    removed = 0
    for rel in (
        "usr/sbin/nginx",
        "etc/nginx",
        "etc/autowebconfig",
        "usr/html",
        "usr/bin/tcpdump",
        "usr/bin/hexedit",
        "usr/bin/htop",
        "usr/sbin/iw",
        "usr/bin/pcre2grep",
        "usr/bin/pcre2test",
        "usr/bin/bt_service",
        "usr/bin/miio_auto_ota",
        "usr/bin/monitor_service",
        "usr/bin/http_service",
        "usr/sbin/perpboot",
        "usr/sbin/perpctl",
        "usr/sbin/perpd",
        "usr/sbin/perphup",
        "usr/sbin/perpls",
        "usr/sbin/perpok",
        "usr/sbin/perpstat",
        "usr/sbin/sissylog",
        "etc/perp",
        "usr/share/zoneinfo/posix",
        "usr/share/zoneinfo/right",
    ):
        p = rootfs / rel
        if p.exists() or p.is_symlink():
            try:
                if p.is_dir() and not p.is_symlink():
                    shutil.rmtree(p)
                else:
                    p.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass

    lib_dir = rootfs / "usr" / "lib"
    if lib_dir.is_dir() and not lib_dir.is_symlink():
        dead_prefixes = (
            "libgfortran.so",
            "libgomp.so",
            "libpcap.so",
            "libnl-",
            "libpcre2-",
            "libstdc++.so",
            "libform.so",
            "libmenu.so",
            "libpanel.so",
            "libatomic_ops",
        )
        for entry in list(lib_dir.iterdir()):
            if entry.name.startswith(dead_prefixes):
                try:
                    entry.unlink(missing_ok=True)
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
            elif member.islnk():
                # A hard link is created on the host with os.link(dest/linkname):
                # linkname is an archive path and must stay inside the rootfs.
                link_name = member.linkname or ""
                while link_name.startswith("./"):
                    link_name = link_name[2:]
                if not link_name or "\x00" in link_name or link_name.startswith("/"):
                    raise ValueError(f"unsafe hard link target: {member.linkname!r}")
                if any(p in ("", "..") for p in Path(link_name).parts):
                    raise ValueError(f"hard link traversal in tar: {member.linkname!r}")
                link_real = (root_real / link_name).resolve()
                if link_real != root_real and root_real not in link_real.parents:
                    raise ValueError(f"hard link escapes rootfs: {member.linkname!r}")
                member.linkname = link_name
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


def _mount_points() -> set[str]:
    """Mount points of this mount namespace (a bind of the same filesystem has the same st_dev)."""
    out: set[str] = set()
    raw = _read_file_capped(Path("/proc/self/mountinfo"), _MAX_MOUNTINFO)
    for line in raw.decode("utf-8", "replace").splitlines():
        fields = line.split(" ")
        if len(fields) > 4:
            mp = fields[4]
            for esc, ch in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
                mp = mp.replace(esc, ch)
            out.add(mp)
    return out


def _rmtree_confined(path: Path) -> None:
    """`shutil.rmtree` that refuses a tree holding a mount point.

    The live rootfs carries the entrypoint's bind mounts (`data` is a bind of
    /data itself); once it is renamed to `.prev`, rmtree would walk through
    them and delete the volume.
    """
    if path.is_symlink():
        raise OSError(f"refusing to remove symlink {path}")
    real = os.path.realpath(path)
    for mp in _mount_points():
        if mp == real or mp.startswith(real.rstrip(os.sep) + os.sep):
            raise OSError(f"refusing to remove {path}: {mp} is a mount point")
    top_dev = os.lstat(real).st_dev
    for dirpath, dirnames, _files in os.walk(real, followlinks=False):
        for name in dirnames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            if os.path.ismount(full) or os.lstat(full).st_dev != top_dev:
                raise OSError(f"refusing to remove {path}: {full} is a mount point")
    shutil.rmtree(real)


def apply_package_to_rootfs(pkg_path: Path, rootfs_dir: Path) -> Path:
    """Unpack OCI `.tar.xz` package and atomically swap into `rootfs_dir`."""
    rootfs_dir = rootfs_dir.resolve()
    parent = rootfs_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    next_dir = parent / f"{rootfs_dir.name}.next"
    prev_dir = parent / f"{rootfs_dir.name}.prev"
    if next_dir.exists():
        _rmtree_confined(next_dir)

    with tempfile.TemporaryDirectory(prefix=".xh-ota-stage-", dir=str(parent)) as stage:
        flat_tar = Path(stage) / "rootfs.tar"
        apple_ota_apply.extract_rootfs_tar(pkg_path, flat_tar)
        _safe_extract_tar(flat_tar, next_dir)

    prune_miot_rootfs(next_dir)
    patch_rootfs_shebangs(next_dir)

    if prev_dir.exists():
        _rmtree_confined(prev_dir)
    moved = rootfs_dir.exists()
    if moved:
        os.replace(rootfs_dir, prev_dir)
    try:
        os.replace(next_dir, rootfs_dir)
    except OSError:
        if moved:
            # put the live tree back: it holds the entrypoint's mounts
            try:
                os.replace(prev_dir, rootfs_dir)
            except OSError:
                pass
        raise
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
    say=None,
) -> str:
    """Process one pending `ota-apply.request` if present.

    Returns `'none'`, `'applied'`, or `'failed'`. `say` takes the log lines
    (default: log); watch_forever hands in a filter that drops repeats.
    """
    say = log if say is None else say
    ext = external_dir if external_dir is not None else (data_root / "external")
    req_path = ext / "ota-apply.request"
    if not req_path.exists() and not req_path.is_symlink():
        return "none"

    req_obj = ota_apply.read_request(req_path)
    if req_obj is None:
        say("invalid or unreadable ota-apply.request; removing")
        try:
            req_path.unlink()
        except OSError:
            pass
        return "failed"

    pkg_field = req_obj.get("package")
    if not isinstance(pkg_field, str) or not pkg_field.strip():
        say("ota-apply.request missing package string")
        return "failed"

    pkg_host = _resolve_data_package(pkg_field, data_root)
    if pkg_host is None:
        say(f"refused or missing OTA package: {pkg_field!r}")
        return "failed"

    try:
        say(f"applying {pkg_host.name} into {rootfs_dir}")
        apply_package_to_rootfs(pkg_host, rootfs_dir)
        try:
            req_path.unlink()
        except OSError:
            pass
        log("OTA rootfs updated successfully")
        return "applied"
    except Exception as exc:  # noqa: BLE001
        say(f"OTA apply failed: {type(exc).__name__}: {exc}")
        return "failed"


def _payload_key(path: Path) -> str:
    obj = ota_apply.read_request(path)
    return json.dumps(obj, sort_keys=True, default=str) if obj is not None else ""


def _reject(req: Path, key: str) -> bool:
    """Move the request aside (only while it still holds `key`). True if it is gone."""
    if _payload_key(req) != key:
        return True  # replaced by a newer request, or already gone: leave it
    target = req.with_name(_REJECTED_NAME)
    try:
        os.replace(req, target)
    except OSError as exc:
        log(f"cannot move {req.name} aside: {exc}")
        return False
    log(f"giving up on {req.name} after {_MAX_ATTEMPTS} failed attempts; moved to {target.name}")
    return True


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
    # Failures of the payload now in the file, and the lines already said about
    # it; both start over when a different payload arrives.
    failing = ""
    fails = 0
    said: set[str] = set()
    given_up = ""  # a payload that could not be moved aside: never tried again

    def say(msg: str) -> None:
        if msg not in said:
            said.add(msg)
            log(msg)

    while not stop.is_set():
        wait_s = _POLL_S
        if req.exists() or req.is_symlink():
            key = _payload_key(req)
            if key and key == given_up:
                stop.wait(_POLL_S)
                continue
            if key != failing:
                failing, fails = key, 0
                said.clear()
            status = process_once(data_root, rootfs_dir, ext, say=say)
            if status == "applied":
                if callable(on_applied):
                    on_applied()
                else:
                    stop.set()
                return
            if status == "failed" and not key:
                failing, fails = "", 0
                wait_s = _FAIL_BACKOFF_S  # unreadable request: process_once removed it
            elif status == "failed":
                fails += 1
                if fails >= _MAX_ATTEMPTS:
                    failing, fails = "", 0
                    if not _reject(req, key):
                        given_up = key
                    wait_s = _POLL_S
                else:
                    wait_s = min(_FAIL_BACKOFF_S * 2 ** (fails - 1), _MAX_BACKOFF_S)
        else:
            failing, fails, given_up = "", 0, ""
        stop.wait(wait_s)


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
