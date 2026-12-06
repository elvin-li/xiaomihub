"""Shared OTA archive confinement, regular-file opens, and retry tracking."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat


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
