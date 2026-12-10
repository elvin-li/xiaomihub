"""Shared OTA archive confinement, regular-file opens, package resolution, and retry tracking."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

MAX_TAR_MEMBERS = 50_000
MAX_TAR_BYTES = 512 * 1024 * 1024
_DATA_PREFIX = "/data/"


def safe_member_path(name: str) -> str:
    """Validate and normalize a relative tar member path."""
    text = (name or "").strip()
    while text.startswith("./"):
        text = text[2:]
    if not text or "\x00" in text or text.startswith("/"):
        raise ValueError(f"invalid archive member path: {name!r}")
    parts = Path(text).parts
    if any(p in ("", "..") for p in parts):
        raise ValueError(f"archive member escapes root: {name!r}")
    return text


def confined_path(root: Path, *parts: str) -> Path | None:
    """Return ``root.joinpath(*parts)`` if no component is a symlink and resolved target stays under ``root``."""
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


def resolve_data_package(
    package: str,
    data_root: Path,
    *,
    allow_symlinks: bool = False,
) -> Path:
    """Map ``/data/<rel>`` onto a regular file confined under ``data_root``."""
    if not isinstance(package, str):
        raise ValueError("package is not a string")
    text = package.strip()
    if not text or "\x00" in text:
        raise ValueError("package is empty")
    if not text.startswith(_DATA_PREFIX):
        raise ValueError("package is not under /data/")
    rel = text[len(_DATA_PREFIX) :]
    if not rel:
        raise ValueError("package is /data itself")
    rel_path = Path(rel)
    parts = rel_path.parts
    if any(p in ("", "..") for p in parts):
        raise ValueError("package contains ..")
    if not allow_symlinks and "." in parts:
        raise ValueError("package contains .")
    if rel_path.is_absolute() or (parts and parts[0] == "/"):
        raise ValueError("package is not under /data/")
    base = data_root.resolve()
    candidate = data_root.joinpath(*parts)
    try:
        st = candidate.lstat()
    except OSError as exc:
        raise ValueError(f"package is not a file: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        if not allow_symlinks:
            raise ValueError("package is a symlink")
        real = Path(os.path.realpath(candidate))
        try:
            real.relative_to(base)
        except ValueError as exc:
            raise ValueError("package symlink escapes data/") from exc
        if not real.is_file() or real.is_dir():
            raise ValueError("package is not a file")
        return real
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("package is not a file")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise ValueError("package escapes data/") from exc
    return candidate if allow_symlinks else resolved


def account_tar_member(
    member,
    member_count: int,
    total_bytes: int,
    *,
    max_members: int = MAX_TAR_MEMBERS,
    max_bytes: int = MAX_TAR_BYTES,
    label: str = "tar",
) -> tuple[int, int]:
    """Validate tar member count, non-negative size, and cumulative byte cap."""
    member_count += 1
    if member_count > max_members:
        raise ValueError(f"{label} exceeds {max_members} members")
    if member.size < 0:
        raise ValueError(f"invalid member size in {label}: {member.name!r}")
    if member.isfile():
        total_bytes += int(member.size)
        if total_bytes > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} bytes")
    return member_count, total_bytes


def open_regular_nofollow(path: Path):
    """Open ``path`` read-only without following symlinks and verify regular file."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"archive is not a regular file: {path}")
        fp = os.fdopen(fd, "rb")
        fd = -1
        return fp
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def payload_key(payload: object | None) -> str:
    """Stable serialized key for comparing consecutive OTA requests."""
    return json.dumps(payload, sort_keys=True, default=str) if payload is not None else ""


def reject_request_file(
    path: Path,
    key: str,
    read_fn,
    *,
    rejected_name: str,
    max_attempts: int,
    log_fn,
) -> bool:
    """Move a repeatedly failing request aside unless another request replaced it."""
    if payload_key(read_fn(path)) != key:
        return True
    target = path.with_name(rejected_name)
    try:
        os.replace(path, target)
    except OSError as exc:
        log_fn(f"cannot move {path.name} aside: {exc}")
        return False
    log_fn(f"giving up on {path.name} after {max_attempts} failed attempts; moved to {target.name}")
    return True


class RequestRetryTracker:
    """Track consecutive OTA request failures and quarantine stuck requests."""

    __slots__ = ("max_attempts", "failing", "fails", "given_up")

    def __init__(self, max_attempts: int = 5) -> None:
        self.max_attempts = max_attempts
        self.failing = ""
        self.fails = 0
        self.given_up = ""

    def should_skip(self, payload: object | None) -> tuple[bool, str]:
        if payload is None:
            self.failing = ""
            self.fails = 0
            return True, ""
        key = payload_key(payload)
        if key and key == self.given_up:
            return True, key
        if key != self.failing:
            self.failing = key
            self.fails = 0
        return False, key

    def note_success(self) -> None:
        self.failing = ""
        self.fails = 0
        self.given_up = ""

    def note_failure(
        self,
        path: Path,
        key: str,
        read_fn,
        *,
        rejected_name: str,
        log_fn,
    ) -> None:
        self.fails += 1
        if self.fails >= self.max_attempts and key:
            if not reject_request_file(
                path,
                key,
                read_fn,
                rejected_name=rejected_name,
                max_attempts=self.max_attempts,
                log_fn=log_fn,
            ):
                self.given_up = key
            self.failing = ""
            self.fails = 0
