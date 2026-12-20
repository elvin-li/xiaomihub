"""Shared bounded file reads, atomic writes, and bool parsing.

Stdlib-only and safe to import early from any container or host module.
"""
from __future__ import annotations

import contextlib
import errno
import json
import os
from pathlib import Path
import re
import stat
import time

_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"0", "false", "no", "off"})
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
STALE_TMP_AGE_S = 3600.0
_IDENTICAL_SHORT_CIRCUIT_LIMIT = 4 * 1024 * 1024


def env_str(name: str) -> str:
    """Return stripped environment variable value, or empty string."""
    return (os.environ.get(name) or "").strip()


def repo_root(default_root: Path) -> Path:
    """Resolve repository root from ``XIAOMIHUB_ROOT`` or fall back to ``default_root``."""
    raw = env_str("XIAOMIHUB_ROOT")
    return Path(raw) if raw else default_root


def data_dir(default_root: Path) -> Path:
    """Resolve persistent data directory from ``XH_DATA_DIR`` or ``repo_root/data``."""
    raw = env_str("XH_DATA_DIR")
    return Path(raw) if raw else repo_root(default_root) / "data"


def env_flag(name: str, *, default: bool = False) -> bool:
    """Read an environment boolean using canonical truth/false token sets."""
    parsed = parse_bool(os.environ.get(name))
    return default if parsed is None else parsed


def first_env_flag(names: tuple[str, ...]) -> str | None:
    """Return the first enabled environment flag name from ``names``, or None."""
    return next((name for name in names if env_flag(name)), None)


def is_offline_env(*extra_vars: str) -> bool:
    """Return True when ``XH_OFFLINE`` or any override variable in ``extra_vars`` is enabled."""
    if env_flag("XH_OFFLINE"):
        return True
    return any(env_flag(var) for var in extra_vars)


def local_config_path(env_override: str, filename: str, default_root: Path) -> Path:
    """Resolve config path from override env, ``XH_DATA_DIR``, or ``default_root/data/local``."""
    override = env_str(env_override)
    if override:
        return Path(override)
    return data_dir(default_root) / "local" / filename


def read_bytes_capped(
    path: os.PathLike | str | bytes,
    max_bytes: int,
    *,
    follow_symlinks: bool = False,
    nonblock: bool = True,
    truncate: bool = False,
) -> bytes | None:
    """Read up to ``max_bytes`` from a regular file without blocking on FIFOs."""
    if isinstance(path, int):
        return None
    flags = os.O_RDONLY
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    if nonblock:
        flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        target = os.fspath(path)
        fd = os.open(target, flags)
    except (OSError, TypeError, ValueError, UnicodeError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if not truncate and st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes if truncate else max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        return None
    finally:
        _close_quietly(fd)
    raw = b"".join(chunks)
    if not truncate and len(raw) > max_bytes:
        return None
    return raw


def _close_quietly(fd: int) -> None:
    if fd >= 0:
        with contextlib.suppress(OSError):
            os.close(fd)


def read_json_status_capped(
    path: Path,
    max_bytes: int = 65536,
    *,
    expect_dict: bool = True,
    follow_symlinks: bool = False,
    nonblock: bool = True,
) -> tuple[str, dict | object | None]:
    """Read a bounded JSON file, distinguishing ``missing``, ``invalid``, and ``ok``."""
    if isinstance(path, int):
        return ("invalid", None)
    flags = os.O_RDONLY
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    if nonblock:
        flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        target = os.fspath(path)
        fd = os.open(target, flags)
    except FileNotFoundError:
        return ("missing", None)
    except (OSError, TypeError, ValueError, UnicodeError):
        return ("invalid", None)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ("invalid", None)
        if st.st_size > max_bytes:
            return ("invalid", None)
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        return ("invalid", None)
    finally:
        _close_quietly(fd)
    raw = b"".join(chunks)
    if not raw or len(raw) > max_bytes:
        return ("invalid", None)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return ("invalid", None)
    if expect_dict and not isinstance(obj, dict):
        return ("invalid", None)
    return ("ok", obj)


def read_json_capped(
    path: Path,
    max_bytes: int = 65536,
    *,
    expect_dict: bool = True,
    follow_symlinks: bool = False,
    nonblock: bool = True,
) -> dict | object | None:
    """Read and parse a bounded JSON file; return ``None`` on error."""
    status, obj = read_json_status_capped(
        path,
        max_bytes=max_bytes,
        expect_dict=expect_dict,
        follow_symlinks=follow_symlinks,
        nonblock=nonblock,
    )
    return obj if status == "ok" else None


def fsync_dir(path: Path) -> None:
    """Fsync parent directory after an atomic rename, ignoring unsupported filesystems."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        _close_quietly(fd)


def sweep_stale_tmp(
    parent: Path,
    prefix: str,
    *,
    suffix: str = "",
    max_age_s: float = STALE_TMP_AGE_S,
) -> None:
    """Remove leftover temporary files older than ``max_age_s``."""
    now = time.time()
    try:
        entries = list(parent.iterdir())
    except OSError:
        return
    for entry in entries:
        name = entry.name
        if not name.startswith(prefix) or (suffix and not name.endswith(suffix)):
            continue
        try:
            if entry.is_file() and now - entry.stat().st_mtime > max_age_s:
                entry.unlink()
        except OSError:
            pass


def dump_json_utf8(
    payload: object,
    *,
    indent: int | None = 2,
    sort_keys: bool = False,
    separators: tuple[str, str] | None = None,
    default=None,
    allow_nan: bool = True,
) -> str:
    """Serialize JSON keeping UTF-8 text when possible and falling back to ASCII on lone surrogates."""
    text = (
        json.dumps(
            payload,
            ensure_ascii=False,
            indent=indent,
            sort_keys=sort_keys,
            separators=separators,
            default=default,
            allow_nan=allow_nan,
        )
        + "\n"
    )
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return (
            json.dumps(
                payload,
                ensure_ascii=True,
                indent=indent,
                sort_keys=sort_keys,
                separators=separators,
                default=default,
                allow_nan=allow_nan,
            )
            + "\n"
        )
    return text


def mkstemp_sibling(
    dir_path: os.PathLike | str,
    prefix: str = ".tmp.",
    suffix: str = "",
) -> tuple[int, str]:
    """Create an exclusive ``0600`` sibling temp file without importing ``tempfile``/``shutil``."""
    dstr = os.fspath(dir_path)
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    for _ in range(32):
        cand = os.path.join(dstr, f"{prefix}{os.urandom(8).hex()}{suffix}")
        try:
            return os.open(cand, flags, 0o600), cand
        except OSError as exc:
            if exc.errno == errno.EEXIST:
                continue
            raise
    raise FileExistsError(f"could not allocate temp file in {dstr}")


def _matches_existing_nofollow(
    path: Path,
    data: bytes,
    *,
    mode: int | None,
    sync: bool,
) -> bool:
    """Return True when ``path`` is a regular non-symlink holding exact ``data``."""
    target_len = len(data)
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_size != target_len:
        return False
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return False
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size != target_len:
            return False
        chunks: list[bytes] = []
        total = 0
        while total < target_len:
            chunk = os.read(fd, min(65536, target_len - total))
            if not chunk:
                return False
            chunks.append(chunk)
            total += len(chunk)
        if os.read(fd, 1) != b"":
            return False
        if b"".join(chunks) != data:
            return False
        mode_repaired = False
        if mode is not None and stat.S_IMODE(fst.st_mode) != mode:
            os.fchmod(fd, mode)
            mode_repaired = True
        if sync and mode_repaired:
            with contextlib.suppress(OSError):
                os.fsync(fd)
    except OSError:
        return False
    finally:
        _close_quietly(fd)
    return True


def confined_path(root: Path, *parts: str) -> Path | None:
    """Return ``root.joinpath(*parts)`` if no component is a symlink and target stays under ``root``."""
    try:
        root_real = root.resolve()
        cur = root
        for part in parts:
            if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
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


def _open_dir_nofollow(name: str, *, dir_fd: int | None = None, create: bool = False, mode: int = 0o755) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        return os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        if not create:
            raise
    try:
        os.mkdir(name, mode, dir_fd=dir_fd)
    except FileExistsError:
        pass
    return os.open(name, flags, dir_fd=dir_fd)


def _normalize_rel_parts(rel_parts: tuple[str, ...] | list[str] | str) -> tuple[str, ...]:
    if isinstance(rel_parts, str):
        if not rel_parts or rel_parts.startswith("/") or "\x00" in rel_parts:
            raise OSError(f"invalid confined relative path: {rel_parts!r}")
        raw = Path(rel_parts).parts
    else:
        raw = tuple(rel_parts)
    if not raw:
        raise OSError("empty confined relative path")
    out: list[str] = []
    for part in raw:
        if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
            raise OSError(f"unsafe confined path component: {part!r}")
        out.append(part)
    return tuple(out)


def confined_mkdir(root: Path, *parts: str, mode: int = 0o755) -> Path:
    """Create ``root.joinpath(*parts)`` walking each component with ``O_DIRECTORY | O_NOFOLLOW``."""
    clean = _normalize_rel_parts(parts)
    if root.is_symlink():
        raise OSError(f"refusing symlink root: {root}")
    root.mkdir(parents=True, exist_ok=True)
    dfd = _open_dir_nofollow(os.fspath(root), create=False)
    try:
        for part in clean:
            next_fd = _open_dir_nofollow(part, dir_fd=dfd, create=True, mode=mode)
            os.close(dfd)
            dfd = next_fd
    finally:
        _close_quietly(dfd)
    return root.joinpath(*clean)


def confined_write_bytes(
    root: Path,
    rel_parts: tuple[str, ...] | list[str] | str,
    data: bytes,
    *,
    mode: int = 0o600,
    sync: bool = True,
    fsync_parent: bool = False,
    dir_mode: int = 0o755,
) -> Path:
    """Atomically write ``data`` strictly inside ``root`` using component-wise ``O_NOFOLLOW`` ``dir_fd`` walks.

    Refuses symlinks at every parent component and at the leaf, preventing
    writes from escaping ``root`` via e.g. ``tmp -> /data`` or ``usr -> /mnt``.
    """
    clean = _normalize_rel_parts(rel_parts)
    if root.is_symlink():
        raise OSError(f"refusing symlink root: {root}")
    root.mkdir(parents=True, exist_ok=True)
    dfd = _open_dir_nofollow(os.fspath(root), create=False)
    fd = -1
    tmp_name = ""
    try:
        for part in clean[:-1]:
            next_fd = _open_dir_nofollow(part, dir_fd=dfd, create=True, mode=dir_mode)
            os.close(dfd)
            dfd = next_fd
        leaf = clean[-1]
        try:
            lst = os.lstat(leaf, dir_fd=dfd)
        except FileNotFoundError:
            lst = None
        if lst is not None:
            if stat.S_ISLNK(lst.st_mode):
                raise OSError(f"refusing to write symlink: {leaf}")
            if stat.S_ISDIR(lst.st_mode):
                raise OSError(f"refusing to overwrite directory: {leaf}")
        create_flags = (
            os.O_RDWR
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        for _ in range(32):
            cand = f".{leaf}.{os.urandom(8).hex()}.tmp"
            try:
                fd = os.open(cand, create_flags, mode=0o600, dir_fd=dfd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd < 0:
            raise FileExistsError(f"could not allocate confined temp file for {leaf}")
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        if sync:
            os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp_name = ""
        if fsync_parent:
            with contextlib.suppress(OSError):
                os.fsync(dfd)
    except BaseException:
        _close_quietly(fd)
        if tmp_name:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dfd)
        raise
    finally:
        _close_quietly(dfd)
    return root.joinpath(*clean)


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    mode: int | None = None,
    sync: bool = True,
    fsync_parent: bool = False,
    refuse_symlink: bool = True,
    tmp_prefix: str | None = None,
    tmp_suffix: str = "",
    skip_if_unchanged: bool = True,
) -> None:
    """Atomically write ``data`` to ``path`` via sibling temp file + ``os.replace``."""
    if refuse_symlink and path.is_symlink():
        raise OSError(f"refusing to write symlink: {path.name}")
    if (
        skip_if_unchanged
        and len(data) <= _IDENTICAL_SHORT_CIRCUIT_LIMIT
        and _matches_existing_nofollow(path, data, mode=mode, sync=sync)
    ):
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    prefix = tmp_prefix if tmp_prefix is not None else ("." + path.name + ".")
    fd, tmp = mkstemp_sibling(path.parent, prefix=prefix, suffix=tmp_suffix)
    try:
        if mode is not None:
            os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        if sync:
            os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
    except BaseException:
        _close_quietly(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    if fsync_parent:
        fsync_dir(path.parent)


def atomic_write_text(
    path: Path,
    text: str,
    *,
    mode: int | None = None,
    sync: bool = True,
    fsync_parent: bool = False,
    refuse_symlink: bool = True,
    tmp_prefix: str | None = None,
    tmp_suffix: str = "",
    skip_if_unchanged: bool = True,
) -> None:
    """Atomically write UTF-8 text to ``path``."""
    atomic_write_bytes(
        path,
        text.encode("utf-8"),
        mode=mode,
        sync=sync,
        fsync_parent=fsync_parent,
        refuse_symlink=refuse_symlink,
        tmp_prefix=tmp_prefix,
        tmp_suffix=tmp_suffix,
        skip_if_unchanged=skip_if_unchanged,
    )


def atomic_write_json(
    path: Path,
    payload: object,
    *,
    mode: int | None = None,
    sync: bool = True,
    fsync_parent: bool = False,
    refuse_symlink: bool = True,
    allow_nan: bool = False,
    skip_if_unchanged: bool = True,
) -> None:
    """Serialize ``payload`` as compact JSON + newline and write atomically."""
    raw = (
        json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=allow_nan) + "\n"
    ).encode("utf-8")
    atomic_write_bytes(
        path,
        raw,
        mode=mode,
        sync=sync,
        fsync_parent=fsync_parent,
        refuse_symlink=refuse_symlink,
        skip_if_unchanged=skip_if_unchanged,
    )


def atomic_copy_file(
    src: Path,
    dst: Path,
    *,
    mode: int = 0o600,
    max_bytes: int | None = None,
    sync: bool = True,
    follow_symlinks: bool = False,
) -> bool:
    """Atomically copy regular file ``src`` to ``dst`` without shell invocations."""
    flags = os.O_RDONLY | (0 if follow_symlinks else getattr(os, "O_NOFOLLOW", 0))
    fd = os.open(src, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"source is not a regular file: {src}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise OSError(f"source exceeds {max_bytes} bytes: {src}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        out_fd, tmp_name = mkstemp_sibling(dst.parent, prefix=f".{dst.name}.", suffix=".tmp")
        try:
            os.fchmod(out_fd, mode)
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise OSError(f"source exceeds {max_bytes} bytes: {src}")
                view = memoryview(chunk)
                while view:
                    written = os.write(out_fd, view)
                    if written <= 0:
                        raise OSError("short write")
                    view = view[written:]
            if sync:
                os.fsync(out_fd)
            os.close(out_fd)
            out_fd = -1
            os.replace(tmp_name, dst)
        except BaseException:
            _close_quietly(out_fd)
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise
    finally:
        _close_quietly(fd)
    return True


def parse_bool(
    val: object,
    *,
    true_flags: frozenset[str] = _TRUE_FLAGS,
    false_flags: frozenset[str] = _FALSE_FLAGS,
) -> bool | None:
    """Parse flexible boolean config values without guessing unknown strings."""
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        text = val.strip().lower()
        if text in true_flags:
            return True
        if text in false_flags:
            return False
    return None


def clean_text(val: object, max_len: int = 128) -> str:
    """Strip control characters and outer whitespace, capping at ``max_len``."""
    if not isinstance(val, str) or not val:
        return ""
    text = val if val.isprintable() else _CTRL_RE.sub("", val)
    return text.strip()[:max_len]


def ip_sort_key(value: object, *, blank_first: bool = True) -> tuple:
    """Sort key for addresses: blank (optional), numeric IPv4 octets, then text."""
    ip = str(value or "").strip()
    if not ip:
        return (0, (), "") if blank_first else (1, (), "")
    if ip.isascii():
        parts = ip.split(".")
        if len(parts) == 4:
            a, b, c, d = parts
            if (
                1 <= len(a) <= 3 and a.isdigit()
                and 1 <= len(b) <= 3 and b.isdigit()
                and 1 <= len(c) <= 3 and c.isdigit()
                and 1 <= len(d) <= 3 and d.isdigit()
            ):
                oa, ob, oc, od = int(a), int(b), int(c), int(d)
                if oa <= 255 and ob <= 255 and oc <= 255 and od <= 255:
                    return (1 if blank_first else 0, (oa, ob, oc, od), ip)
    return (2 if blank_first else 1, (), ip)
