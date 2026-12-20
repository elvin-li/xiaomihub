#!/usr/bin/env python3
"""Mac-side OTA watcher for Apple `container`: unpack tar.xz + rebuild xiaomihub.

Watches `external/ota-apply.request` written by `ot/centralctl_peer.py` when
vendor `miio_ota` finishes verifying `/data/ota_package.tar.xz` and calls
`miio_ota_post_script.sh`.

Reuses `ot/ota_apply.py`'s path-containment (`map_package`) and bounded
request-reader (`read_request`) so symlinks, `..`, and non-regular files are
refused identically. Extracts the OCI image rootfs layer(s) into
`image/armv7_image.tar` atomically (keeping `image/armv7_image.tar.prev`) and
runs `XH_OTA_APPLY=0 /bin/sh scripts/apple-up.sh rebuild` so this watcher is
not terminated by its own child rebuild.
"""
from __future__ import annotations

import json
import os
import posixpath
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "ot", ROOT / "lib", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ota_apply
import ota_common
import runtime
import safeio
from loglimit import write_line as _write_line

_POLL_S = 15.0
_FAIL_BACKOFF_S = 15.0
_MAX_ATTEMPTS = 5
_REJECTED_NAME = "ota-apply.rejected"
_MAX_META_BYTES = 1024 * 1024
_MAX_LAYERS = 32
_MAX_LAYER_BYTES = ota_common.MAX_TAR_BYTES
_MAX_TAR_MEMBERS = ota_common.MAX_TAR_MEMBERS
_COPY_CHUNK = 64 * 1024
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: apple_ota_apply.py   (takes no arguments)
Mac-side Apple container OTA watcher for external/ota-apply.request."""

_STOP = threading.Event()


def log(msg: str) -> None:
    _write_line(sys.stderr, f"[apple-ota] {msg}\n")


def _read_member_capped(tf: tarfile.TarFile, member_name: str, max_bytes: int = _MAX_META_BYTES) -> bytes:
    member = _find_member(tf, member_name, kind="archive entry")
    if member.size > max_bytes:
        raise ValueError(f"archive entry {member_name} exceeds {max_bytes} bytes")
    fp = tf.extractfile(member)
    if fp is None:
        raise ValueError(f"cannot read archive entry {member_name}")
    try:
        data = fp.read(max_bytes + 1)
    finally:
        fp.close()
    if len(data) > max_bytes:
        raise ValueError(f"archive entry {member_name} exceeds {max_bytes} bytes")
    return data


def _find_member(tf: tarfile.TarFile, name: str, *, kind: str = "layer") -> tarfile.TarInfo:
    clean = ota_common.safe_member_path(name)
    names = set(tf.getnames())
    for cand in (name, clean, "./" + clean):
        if cand in names:
            info = tf.getmember(cand)
            if not info.isfile():
                raise ValueError(f"{kind} {name} is not a regular file")
            return info
    raise ValueError(f"archive missing {kind} {name}" if kind != "archive entry" else f"archive missing {name}")


def _copy_layer_to_file(tf: tarfile.TarFile, info: tarfile.TarInfo, dest_path: Path, max_bytes: int = _MAX_LAYER_BYTES) -> int:
    if info.size < 0 or info.size > max_bytes:
        raise ValueError(f"layer {info.name} exceeds {max_bytes} bytes")
    src = tf.extractfile(info)
    if src is None:
        raise ValueError(f"cannot open layer {info.name}")
    written = 0
    try:
        with open(dest_path, "wb") as dst:
            while True:
                chunk = src.read(_COPY_CHUNK)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise ValueError(f"layer {info.name} exceeds {max_bytes} bytes")
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
    finally:
        src.close()
    return written


def _norm_oci_path(name: str) -> str:
    """Normalize an OCI layer tar path while rejecting traversal segments."""
    if "\x00" in name:
        raise ValueError(f"invalid NUL in OCI tar path: {name!r}")
    parts: list[str] = []
    for seg in name.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            raise ValueError(f"path traversal in OCI tar path: {name!r}")
        parts.append(seg)
    return posixpath.join(*parts) if parts else ""


def _merge_layers(layer_paths: list[Path], out_tar: Path) -> None:
    """Merge multiple OCI layer tarballs applying `.wh.<name>` and `.wh..wh..opq` rules."""
    member_count = 0
    total_bytes = 0
    # norm_path -> (layer_idx, member_idx, is_dir)
    entries: dict[str, tuple[int, int, bool]] = {}

    for layer_idx, lp in enumerate(layer_paths):
        with ota_common.open_regular_nofollow(lp) as lfp, tarfile.open(fileobj=lfp, mode="r:*") as ltf:
            for member_idx, member in enumerate(ltf):
                member_count, total_bytes = ota_common.account_tar_member(
                    member,
                    member_count,
                    total_bytes,
                    max_members=_MAX_TAR_MEMBERS,
                    max_bytes=_MAX_LAYER_BYTES,
                    label="merged layers",
                )
                norm = _norm_oci_path(member.name)
                if not norm:
                    continue
                parent, base = posixpath.split(norm)
                if base == ".wh..wh..opq":
                    prefix = f"{parent}/" if parent else ""
                    for k in [
                        k
                        for k, (src_layer, _, _) in entries.items()
                        if src_layer < layer_idx and (not prefix or k.startswith(prefix))
                    ]:
                        del entries[k]
                elif base.startswith(".wh."):
                    target_name = base[4:]
                    if target_name:
                        target = f"{parent}/{target_name}" if parent else target_name
                        tprefix = f"{target}/"
                        for k in [
                            k
                            for k, (src_layer, _, _) in entries.items()
                            if src_layer < layer_idx and (k == target or k.startswith(tprefix))
                        ]:
                            del entries[k]
                else:
                    prev = entries.get(norm)
                    if prev is not None and prev[0] < layer_idx and prev[2] != member.isdir():
                        nprefix = f"{norm}/"
                        for k in [
                            k
                            for k, (src_layer, _, _) in entries.items()
                            if src_layer < layer_idx and k.startswith(nprefix)
                        ]:
                            del entries[k]
                    entries[norm] = (layer_idx, member_idx, member.isdir())

    keep_by_layer: dict[int, set[int]] = {}
    for src_layer, member_idx, _ in entries.values():
        keep_by_layer.setdefault(src_layer, set()).add(member_idx)

    with tarfile.open(out_tar, "w") as out:
        for layer_idx, lp in enumerate(layer_paths):
            keep = keep_by_layer.get(layer_idx)
            if not keep:
                continue
            with ota_common.open_regular_nofollow(lp) as lfp, tarfile.open(fileobj=lfp, mode="r:*") as ltf:
                for member_idx, member in enumerate(ltf):
                    if member_idx not in keep:
                        continue
                    if member.isfile():
                        fp = ltf.extractfile(member)
                        try:
                            out.addfile(member, fp)
                        finally:
                            if fp is not None:
                                fp.close()
                    else:
                        out.addfile(member)


def extract_rootfs_tar(
    package: Path,
    dest_tar: Path,
    *,
    backup: bool = True,
    package_fp=None,
) -> tuple[str, str]:
    """Extract OCI tar/tar.xz rootfs layer(s) into ``dest_tar`` atomically.

    When ``backup=True`` and ``dest_tar`` exists, copies it to ``.tar.prev``
    and fails fast if backup creation fails. When ``package_fp`` is provided,
    reads directly from that already-verified open file object (no reopen).
    Returns ``(repo_tag, arch)``.
    """
    dest_tar.parent.mkdir(parents=True, exist_ok=True)
    own_fp = package_fp is None
    pfp = ota_common.open_regular_nofollow(package) if own_fp else package_fp
    try:
        with tarfile.open(fileobj=pfp, mode="r:*") as tf:
            manifest_raw = _read_member_capped(tf, "manifest.json")
            manifest = json.loads(manifest_raw.decode("utf-8"))
            if not isinstance(manifest, list) or not manifest or not isinstance(manifest[0], dict):
                raise ValueError("manifest.json is not a non-empty list")
            entry = manifest[0]
            tags = entry.get("RepoTags")
            repo_tag = str(tags[0]) if isinstance(tags, list) and tags else "central_software_pack:ota"
            arch = "arm"
            cfg_name = entry.get("Config")
            if isinstance(cfg_name, str) and cfg_name.strip():
                cfg_raw = _read_member_capped(tf, cfg_name)
                cfg = json.loads(cfg_raw.decode("utf-8"))
                if isinstance(cfg, dict) and isinstance(cfg.get("architecture"), str):
                    arch = cfg["architecture"].strip() or "arm"
            layers = entry.get("Layers")
            if not isinstance(layers, list) or not layers or not all(isinstance(x, str) for x in layers):
                raise ValueError("manifest.json has no Layers")
            if len(layers) > _MAX_LAYERS:
                raise ValueError(f"manifest.json exceeds {_MAX_LAYERS} layers")
            if len(set(layers)) != len(layers):
                raise ValueError("manifest.json contains duplicate Layers")

            fd, tmp_name = tempfile.mkstemp(prefix=".armv7_image.", suffix=".tar", dir=str(dest_tar.parent))
            os.close(fd)
            tmp_path = Path(tmp_name)
            try:
                if len(layers) == 1:
                    layer_info = _find_member(tf, layers[0])
                    _copy_layer_to_file(tf, layer_info, tmp_path, _MAX_LAYER_BYTES)
                else:
                    with tempfile.TemporaryDirectory(prefix="xh-ota-layers-") as ldir:
                        extracted: list[Path] = []
                        rem_bytes = _MAX_LAYER_BYTES
                        for idx, lname in enumerate(layers):
                            linfo = _find_member(tf, lname)
                            lp = Path(ldir) / f"layer_{idx}.tar"
                            used = _copy_layer_to_file(tf, linfo, lp, rem_bytes)
                            rem_bytes -= used
                            extracted.append(lp)
                        _merge_layers(extracted, tmp_path)

                if backup and dest_tar.is_file() and not dest_tar.is_symlink():
                    backup_path = dest_tar.with_suffix(".tar.prev")
                    if backup_path.is_symlink():
                        raise OSError(f"refusing symlink backup target: {backup_path}")
                    safeio.atomic_copy_file(dest_tar, backup_path, mode=0o600, follow_symlinks=False)
                os.replace(tmp_path, dest_tar)
            except BaseException:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
    finally:
        if own_fp:
            pfp.close()
    return repo_tag, arch


_STATE_FILE_NAME = ".apple-ota-state.json"


def _read_apple_state(image_dir: Path) -> str:
    obj = safeio.read_json_capped(image_dir / _STATE_FILE_NAME, 4096, follow_symlinks=False, nonblock=True)
    if isinstance(obj, dict) and isinstance(obj.get("phase"), str):
        return obj["phase"]
    return "idle"


def _write_apple_state(image_dir: Path, phase: str) -> None:
    image_dir.mkdir(parents=True, exist_ok=True)
    safeio.atomic_write_json(
        image_dir / _STATE_FILE_NAME,
        {"phase": phase},
        mode=0o600,
        sync=True,
        fsync_parent=True,
        refuse_symlink=True,
        skip_if_unchanged=False,
    )


def apply_package(
    package: str,
    root: Path,
    *,
    run=subprocess.run,
    receipt: dict | None = None,
    ext_dir: Path | None = None,
    hmac_key: bytes | None = None,
    health_check=None,
) -> bool:
    """Verify HMAC receipt, stage OCI image separately, backup known-good, rebuild, and rollback on failure."""
    req_ext = ext_dir if ext_dir is not None else ota_apply.request_path(root).parent
    if not isinstance(receipt, dict):
        log("refusing package: missing authenticated HMAC receipt")
        return False
    image_dir = root / "image"
    dest_tar = image_dir / "armv7_image.tar"
    staging_tar = image_dir / "armv7_image.tar.next"
    backup_tar = image_dir / "armv7_image.tar.prev"

    try:
        with ota_apply.open_verified_package(receipt, root / "data", req_ext, key=hmac_key) as (fd, host_pkg):
            dup_fd = os.dup(fd)
            try:
                with os.fdopen(dup_fd, "rb") as verified_fp:
                    os.lseek(dup_fd, 0, os.SEEK_SET)
                    tag, arch = extract_rootfs_tar(host_pkg, staging_tar, backup=False, package_fp=verified_fp)
            except BaseException:
                if staging_tar.exists():
                    try:
                        staging_tar.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise
    except ValueError as exc:
        log(f"refusing package: {exc}")
        return False
    except Exception as exc:
        log(f"failed to unpack staged image: {exc}")
        return False

    try:
        prev_phase = _read_apple_state(image_dir)
        had_active = dest_tar.is_file() and not dest_tar.is_symlink()
        if backup_tar.is_symlink():
            raise OSError(f"refusing symlink backup target: {backup_tar}")
        preserve_existing_prev = prev_phase in ("rebuild_failed", "swapped_pending_health") and backup_tar.is_file()
        if had_active and not preserve_existing_prev:
            # Fail fast if backup cannot be created — never risk losing the known-good image.
            safeio.atomic_copy_file(dest_tar, backup_tar, mode=0o600, sync=True, follow_symlinks=False)
            safeio.fsync_dir(image_dir)
        _write_apple_state(image_dir, "swapped_pending_health")
        os.replace(staging_tar, dest_tar)
        safeio.fsync_dir(image_dir)
    except Exception as exc:
        log(f"failed to backup/stage active image: {exc}")
        try:
            staging_tar.unlink(missing_ok=True)
        except OSError:
            pass
        return False

    def _rollback() -> None:
        if backup_tar.is_file() and not backup_tar.is_symlink():
            try:
                safeio.atomic_copy_file(backup_tar, dest_tar, mode=0o600, sync=True, follow_symlinks=False)
                safeio.fsync_dir(image_dir)
                _write_apple_state(image_dir, "rolled_back")
                return
            except OSError as rb_exc:
                log(f"rollback restore failed: {rb_exc}")
        _write_apple_state(image_dir, "rebuild_failed")

    log(f"staged {tag} (arch={arch}) into {dest_tar}; rebuilding Apple container")
    from ot.mips import compat as mips_compat

    mips_compat.invalidate_all_compat_caches(root / "data")
    env = dict(os.environ)
    env["XH_OTA_APPLY"] = "0"
    res = run(
        ["/bin/sh", str(root / "scripts" / "apple-up.sh"), "rebuild"],
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip().splitlines()
        tail = err[-1] if err else f"exit {res.returncode}"
        log(f"apple-up.sh rebuild failed: {tail}; restoring previous image")
        _rollback()
        return False
    if callable(health_check) and not health_check(root):
        log("post-rebuild health check failed; restoring previous image")
        _rollback()
        return False
    _write_apple_state(image_dir, "committed")
    log(f"applied {tag} (arch={arch}) on Apple container")
    return True


def process_once(root: Path | None = None, *, run=subprocess.run, health_check=None) -> str:
    base = root if root is not None else ota_apply.repo_root()
    req = ota_apply.request_path(base)
    try:
        st = req.lstat()
    except FileNotFoundError:
        return "none"
    except OSError as exc:
        log(f"cannot stat {req}: {exc}")
        return "failed"
    if not stat.S_ISREG(st.st_mode):
        log(f"refusing non-regular request {req}")
        try:
            req.unlink()
        except OSError:
            pass
        return "invalid"
    _ = st
    req_obj = ota_apply.read_request(req)
    pkg = req_obj.get("package") if isinstance(req_obj, dict) else None
    if not isinstance(pkg, str) or not pkg.strip():
        log(f"ignoring invalid request {req}")
        try:
            req.unlink()
        except OSError:
            pass
        return "invalid"
    if apply_package(pkg, base, run=run, receipt=req_obj, ext_dir=req.parent, health_check=health_check):
        ota_apply.consume_request(req, req_obj)
        return "applied"
    return "failed"


def _handle_signal(_signum, _frame) -> None:
    _STOP.set()


def main(argv: list[str] | None = None) -> int:
    rc = runtime.argless(argv, "apple_ota_apply.py", USAGE)
    if rc is not None:
        return rc

    try:
        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)
    except ValueError:
        pass

    root = ota_apply.repo_root()
    req = ota_apply.request_path(root)
    log(f"watching {req}")
    tracker = ota_common.RequestRetryTracker(_MAX_ATTEMPTS)
    while not _STOP.is_set():
        payload = ota_apply.read_request(req) if (req.exists() or req.is_symlink()) else None
        skip, key = tracker.should_skip(payload)
        if skip:
            _STOP.wait(_POLL_S)
            continue
        status = process_once(root)
        if status == "failed" and key:
            tracker.note_failure(
                req,
                key,
                ota_apply.read_request,
                rejected_name=_REJECTED_NAME,
                log_fn=log,
            )
        else:
            tracker.note_success()
        _STOP.wait(_FAIL_BACKOFF_S if status == "failed" else _POLL_S)
    log("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
