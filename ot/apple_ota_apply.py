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
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "ot", ROOT / "lib", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ota_apply  # noqa: E402
import ota_common  # noqa: E402
import safeio  # noqa: E402
from loglimit import write_line as _write_line  # noqa: E402

_POLL_S = 15.0
_FAIL_BACKOFF_S = 15.0
_MAX_ATTEMPTS = 5
_REJECTED_NAME = "ota-apply.rejected"
_MAX_META_BYTES = 1024 * 1024
_MAX_LAYERS = 32
_MAX_LAYER_BYTES = 512 * 1024 * 1024
_MAX_TAR_MEMBERS = 50_000
_COPY_CHUNK = 64 * 1024
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: apple_ota_apply.py   (takes no arguments)
Mac-side Apple container OTA watcher for external/ota-apply.request."""

_STOP = threading.Event()


def log(msg: str) -> None:
    _write_line(sys.stderr, f"[apple-ota] {msg}\n")


def _safe_member_path(name: str) -> str:
    return ota_common.safe_member_path(name)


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
    clean = _safe_member_path(name)
    for cand in (name, clean, "./" + clean):
        try:
            info = tf.getmember(cand)
            if not info.isfile():
                raise ValueError(f"{kind} {name} is not a regular file")
            return info
        except KeyError:
            continue
    raise ValueError(f"archive missing {kind} {name}" if kind != "archive entry" else f"archive missing {name}")


def _open_tar_nofollow(path: Path):
    return ota_common.open_regular_nofollow(path)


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


def _merge_layers(layer_paths: list[Path], out_tar: Path) -> None:
    """Merge multiple OCI layer tarballs in order into one flat rootfs tar."""
    member_count = 0
    total_bytes = 0
    with tarfile.open(out_tar, "w") as out:
        for lp in layer_paths:
            with _open_tar_nofollow(lp) as lfp, tarfile.open(fileobj=lfp, mode="r:*") as ltf:
                for member in ltf:
                    member_count += 1
                    if member_count > _MAX_TAR_MEMBERS:
                        raise ValueError(f"merged layers exceed {_MAX_TAR_MEMBERS} members")
                    if member.size < 0:
                        raise ValueError(f"invalid member size in layer: {member.name!r}")
                    if member.isfile():
                        total_bytes += int(member.size)
                        if total_bytes > _MAX_LAYER_BYTES:
                            raise ValueError(f"merged layers exceed {_MAX_LAYER_BYTES} bytes")
                        fp = ltf.extractfile(member)
                        try:
                            out.addfile(member, fp)
                        finally:
                            if fp is not None:
                                fp.close()
                    else:
                        out.addfile(member)


def _atomic_backup_copy(src: Path, dst: Path) -> None:
    if src.is_symlink() or dst.is_symlink():
        return
    safeio.atomic_copy_file(src, dst, mode=0o600, follow_symlinks=False)


def extract_rootfs_tar(package: Path, dest_tar: Path) -> tuple[str, str]:
    """Extract OCI tar/tar.xz rootfs layer(s) into `dest_tar` atomically.

    Returns `(repo_tag, arch)`.
    """
    dest_tar.parent.mkdir(parents=True, exist_ok=True)
    with _open_tar_nofollow(package) as pfp, tarfile.open(fileobj=pfp, mode="r:*") as tf:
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

            if dest_tar.is_file() and not dest_tar.is_symlink():
                backup = dest_tar.with_suffix(".tar.prev")
                try:
                    _atomic_backup_copy(dest_tar, backup)
                except OSError:
                    pass
            os.replace(tmp_path, dest_tar)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    return repo_tag, arch


def apply_package(package: str, root: Path, *, run=subprocess.run) -> bool:
    """Validate, unpack OCI tar.xz into image/armv7_image.tar, and rebuild."""
    try:
        host_pkg = ota_apply.map_package(package, root)
    except ValueError as exc:
        log(f"refusing package: {exc}")
        return False

    dest_tar = root / "image" / "armv7_image.tar"
    try:
        tag, arch = extract_rootfs_tar(host_pkg, dest_tar)
    except Exception as exc:  # noqa: BLE001
        log(f"failed to unpack {host_pkg}: {exc}")
        return False

    log(f"unpacked {tag} (arch={arch}) into {dest_tar}; rebuilding Apple container")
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
        log(f"apple-up.sh rebuild failed: {tail}")
        return False
    log(f"applied {tag} (arch={arch}) on Apple container")
    return True


def process_once(root: Path | None = None, *, run=subprocess.run) -> str:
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
    pkg = req_obj.get("package") if isinstance(req_obj, dict) else (req_obj if isinstance(req_obj, str) else None)
    if not isinstance(pkg, str) or not pkg.strip():
        log(f"ignoring invalid request {req}")
        try:
            req.unlink()
        except OSError:
            pass
        return "invalid"
    if apply_package(pkg, base, run=run):
        if isinstance(req_obj, dict):
            ota_apply.consume_request(req, req_obj)
        else:
            try:
                req.unlink()
            except OSError:
                pass
        return "applied"
    return "failed"


def _payload_key(path: Path) -> str:
    return ota_common.payload_key(ota_apply.read_request(path))


def _reject_request(req: Path, key: str) -> bool:
    return ota_common.reject_request_file(
        req,
        key,
        ota_apply.read_request,
        rejected_name=_REJECTED_NAME,
        max_attempts=_MAX_ATTEMPTS,
        log_fn=log,
    )


def _handle_signal(_signum, _frame) -> None:
    _STOP.set()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            _write_line(sys.stdout, USAGE + "\n")
            return 0
        _write_line(sys.stderr, f"apple_ota_apply.py: unexpected argument '{args[0]}'\n")
        _write_line(sys.stderr, USAGE + "\n")
        return 2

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
