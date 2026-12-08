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
import stat
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "ot", ROOT / "lib", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ota_apply  # noqa: E402
import ota_common  # noqa: E402
import safeio  # noqa: E402
from loglimit import write_line  # noqa: E402

USAGE = """usage: linux_ota_apply.py   (takes no arguments)
In-container Linux/HAOS OTA watcher for external/ota-apply.request."""
_HELP_WORDS = ("-h", "--help", "help")
_POLL_S = 15.0
_FAIL_BACKOFF_S = 15.0
_MAX_BACKOFF_S = 3600.0
# Failed attempts at one request before it is moved to ota-apply.rejected.
_MAX_ATTEMPTS = 5
_REJECTED_NAME = "ota-apply.rejected"
_MAX_MOUNTINFO = 1024 * 1024
_MAX_SHEBANG_HEAD = 64
_MAX_TAR_MEMBERS = 50_000
_MAX_TAR_BYTES = 512 * 1024 * 1024


def _confined_path(root: Path, *parts: str) -> Path | None:
    """Return `root.joinpath(*parts)` iff no component is a symlink and resolved target stays under `root`."""
    try:
        root_real = root.resolve()
        cur = root
        for part in parts:
            if not part or part in (".", "..") or "/" in part or "\x00" in part:
                return None
            cur = cur / part
            if cur.is_symlink():
                return None
        resolved = cur.resolve()
        if resolved != root_real and root_real not in resolved.parents:
            return None
        return cur
    except OSError:
        return None
def _read_file_capped(path: Path, max_bytes: int = 8 * 1024 * 1024) -> bytes:
    return safeio.read_bytes_capped(path, max_bytes, truncate=True) or b""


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
    miio_ota = _confined_path(rootfs, "usr", "bin", "miio_ota")
    busybox = _confined_path(rootfs, "usr", "bin", "busybox")
    if miio_ota is None or busybox is None or not (miio_ota.is_file() and busybox.is_file()):
        return 0

    import shutil as _shutil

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
        "usr/bin/openssl",
        "usr/bin/sqlite3",
        "usr/bin/log_recorder",
        "etc/log_recorder",
        "etc/init.d/S02log-recorder",
        "usr/sbin/sysctl",
        "usr/sbin/perpboot",
        "usr/sbin/perpctl",
        "usr/sbin/perpd",
        "usr/sbin/perphup",
        "usr/sbin/perpls",
        "usr/sbin/perpok",
        "usr/sbin/perpstat",
        "usr/sbin/sissylog",
        "etc/perp",
        "usr/lib/ossl-modules/legacy.so",
        "usr/lib/engines-3",
        "usr/share/ca-certificates/mozilla",
        "usr/share/zoneinfo/posix",
        "usr/share/zoneinfo/right",
    ):
        parts = Path(rel).parts
        parent_confined = _confined_path(rootfs, *parts[:-1]) if len(parts) > 1 else rootfs
        if parent_confined is None:
            continue
        p = parent_confined / parts[-1]
        if p.exists() or p.is_symlink():
            try:
                if p.is_dir() and not p.is_symlink():
                    _shutil.rmtree(p)
                else:
                    p.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass

    lib_dir = _confined_path(rootfs, "usr", "lib")
    if lib_dir is not None and lib_dir.is_dir() and not lib_dir.is_symlink():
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
            "libncurses.so",
            "libncursesw.so",
            "libtinfo.so",
            "libprocps.so",
            "libatomic_ops",
        )
        for entry in list(lib_dir.iterdir()):
            if entry.name.startswith(dead_prefixes):
                try:
                    entry.unlink(missing_ok=True)
                    removed += 1
                except OSError:
                    pass
    zi_dir = _confined_path(rootfs, "usr", "share", "zoneinfo")
    if zi_dir is not None and zi_dir.is_dir() and not zi_dir.is_symlink():
        keep_zi = frozenset({"Asia", "UTC", "PRC", "GMT", "Universal", "localtime"})
        for entry in list(zi_dir.iterdir()):
            if entry.name in keep_zi:
                continue
            try:
                if entry.is_dir() and not entry.is_symlink():
                    _shutil.rmtree(entry)
                else:
                    entry.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass
    return removed


def log(msg: str) -> None:
    write_line(sys.stderr, f"[linux-ota] {msg}\n")


def _safe_extract_tar(tar_path: Path, dest_dir: Path) -> None:
    """Safely extract a flattened rootfs tar into `dest_dir`, blocking traversal."""
    import tarfile

    dest_dir.mkdir(parents=True, exist_ok=True)
    root_real = dest_dir.resolve()
    member_count = 0
    total_bytes = 0
    with ota_common.open_regular_nofollow(tar_path) as fp, tarfile.open(fileobj=fp, mode="r:*") as tf:
        for member in tf:
            member_count += 1
            if member_count > _MAX_TAR_MEMBERS:
                raise ValueError(f"tar exceeds {_MAX_TAR_MEMBERS} members")
            if member.size < 0:
                raise ValueError(f"invalid negative size in tar: {member.name!r}")
            if member.isfile():
                total_bytes += int(member.size)
                if total_bytes > _MAX_TAR_BYTES:
                    raise ValueError(f"tar exceeds {_MAX_TAR_BYTES} bytes")
            raw_name = (member.name or "").strip()
            if not raw_name.lstrip("./"):
                continue
            name = ota_common.safe_member_path(raw_name)
            parts = Path(name).parts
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
                link_name = ota_common.safe_member_path(member.linkname or "")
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
    bin_dir = _confined_path(rootfs, "usr", "bin")
    if bin_dir is None or not bin_dir.is_dir():
        return 0
    patched = 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    for script in sorted(bin_dir.glob("*.sh")):
        if not script.is_file() or script.is_symlink():
            continue
        try:
            fd = os.open(script, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111) or st.st_size > 256 * 1024:
                    continue
                head = os.read(fd, _MAX_SHEBANG_HEAD)
                if head.startswith(b"#!"):
                    continue
                rest = os.read(fd, 256 * 1024)
            finally:
                os.close(fd)
            tfd, tmp = safeio.mkstemp_sibling(bin_dir, prefix=f".{script.name}.", suffix=".tmp")
            try:
                os.fchmod(tfd, st.st_mode & 0o777)
                with os.fdopen(tfd, "wb") as fp:
                    tfd = -1
                    fp.write(b"#!/bin/sh\n" + head + rest)
                    fp.flush()
                    os.fsync(fp.fileno())
                os.replace(tmp, script)
                patched += 1
            except BaseException:
                if tfd >= 0:
                    try:
                        os.close(tfd)
                    except OSError:
                        pass
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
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
    import shutil as _shutil

    _shutil.rmtree(real)


def apply_package_to_rootfs(pkg_path: Path, rootfs_dir: Path) -> Path:
    """Unpack OCI `.tar.xz` package and atomically swap into `rootfs_dir`."""
    rootfs_dir = rootfs_dir.resolve()
    parent = rootfs_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    next_dir = parent / f"{rootfs_dir.name}.next"
    prev_dir = parent / f"{rootfs_dir.name}.prev"
    if next_dir.exists():
        _rmtree_confined(next_dir)

    import apple_ota_apply as _aoa
    import tempfile as _tempfile

    try:
        with _tempfile.TemporaryDirectory(prefix=".xh-ota-stage-", dir=str(parent)) as stage:
            flat_tar = Path(stage) / "rootfs.tar"
            _aoa.extract_rootfs_tar(pkg_path, flat_tar)
            _safe_extract_tar(flat_tar, next_dir)
            try:
                flat_tar.unlink(missing_ok=True)
            except OSError:
                pass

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
    except BaseException:
        if next_dir.exists():
            try:
                _rmtree_confined(next_dir)
            except OSError:
                pass
        raise
    return rootfs_dir


def _cleanup_stale_ota_trees(rootfs_dir: Path) -> None:
    """Reclaim `.prev` / `.next` / `.xh-ota-stage-*` directories left from earlier OTA swaps."""
    try:
        base = rootfs_dir.resolve()
    except OSError:
        return
    parent = base.parent
    if not parent.is_dir():
        return
    for name in (f"{base.name}.prev", f"{base.name}.next"):
        cand = parent / name
        try:
            st = cand.lstat()
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            try:
                _rmtree_confined(cand)
            except OSError:
                pass
    try:
        with os.scandir(parent) as it:
            for ent in it:
                if ent.name.startswith(".xh-ota-stage-") and ent.is_dir(follow_symlinks=False):
                    try:
                        _rmtree_confined(Path(ent.path))
                    except OSError:
                        pass
    except OSError:
        pass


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
    if not stat.S_ISREG(st.st_mode):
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
        ota_apply.consume_request(req_path, req_obj)
        log("OTA rootfs updated successfully")
        return "applied"
    except Exception as exc:  # noqa: BLE001
        say(f"OTA apply failed: {type(exc).__name__}: {exc}")
        return "failed"


def _payload_key(path: Path) -> str:
    return ota_common.payload_key(ota_apply.read_request(path))


def _reject(req: Path, key: str) -> bool:
    """Move the request aside (only while it still holds `key`). True if it is gone."""
    return ota_common.reject_request_file(
        req,
        key,
        ota_apply.read_request,
        rejected_name=_REJECTED_NAME,
        max_attempts=_MAX_ATTEMPTS,
        log_fn=log,
    )


def watch_forever(
    stop: threading.Event,
    data_root: Path,
    rootfs_dir: Path,
    external_dir: Path | None = None,
    on_applied=None,
) -> None:
    ext = external_dir if external_dir is not None else (data_root / "external")
    req = ext / "ota-apply.request"
    _cleanup_stale_ota_trees(rootfs_dir)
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
