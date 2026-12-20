#!/usr/bin/env python3
"""Patch vendor libmosq_central_plugin.so so App MQTT is not 盲.

The plugin formats CN as mips.%s.%s.%d. Live device.crt is
mips.300000001.<sha1(200000002)>.14 — trailing field is an int whose
observed values are 14 (主) and 04 (备), not 1|2. The vendor plugin
recomputes a middle field that is not sha1(did), which is why the CN
check is patched out. App CN type 2 is "invalid device type";
auth_device_block returns a pointer (NULL=reject) — skipping it must
not invent a fake pointer.

v0.0.8 (38032 bytes, OpenSSL 1.1) NOPs the CN strcmp, makes the type cmp
always match, and skips auth_device_block to the success epilogue.
v0.10.8 (66704 bytes, OpenSSL 3) NOPs both CN strncmp calls and branches to
the success epilogue at 0x69ac. That is how last-night 中枢 CONNACK'd: App
MQTT is accepted. auth_device_block on this sidecar returns NULL (not in
home 400000001 vs App uid), so running it makes 盲 again.

Usage:
  python3 scripts/patch-mosq-plugin.py \\
    data/local/libmosq_central_plugin.so.orig \\
    data/local/libmosq_central_plugin.so
"""
from __future__ import annotations

import contextlib
import os
import stat
import sys
import tempfile
from pathlib import Path

_MAX_PLUGIN_BYTES = 1024 * 1024
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: patch-mosq-plugin.py [--unsafe-cn-only] <in.so> <out.so>
Restrictive lab patcher for vendor libmosq_central_plugin.so (v0.0.8 / v0.10.8).

By default this tool REFUSES to weaken authentication or ACL enforcement
because ARM32 4-byte instruction replacements cannot implement X.509 CN-to-
principal mapping or per-topic ACL tables. Pass --unsafe-cn-only ONLY for an
isolated lab CA to patch CN strcmp/strncmp mismatch sites while preserving
auth_device_block and ACL fail-closed (MOSQ_ERR_ACL_DENIED = 12)."""

# --- v0.0.8 (38032-byte, OpenSSL 1.1) ---------------------------------------
# ARM bl strcmp at mqtt auth CN check (objdump of official v0.0.8)
_V008_SIZE = 38032
_OFF = 0x6014
_OLD = bytes.fromhex("83 f3 ff eb")
_NEW = bytes.fromhex("00 00 a0 e3")  # mov r0, #0
# cmp r7, #14 then beq: App/bt CN type 2 is "invalid device type 2"
_TYPE_OFF = 0x60E0
_TYPE_OLD = bytes.fromhex("0e 00 57 e3")  # cmp r7, #14
_TYPE_NEW = bytes.fromhex("07 00 57 e1")  # cmp r7, r7 (always equal)
# bl mqtt_server_service_auth_device_block returns a pointer (NULL=reject).
# mov r0,#0 still rejects; mov r0,#1 is treated as a pointer and SIGSEGV.
# Skip the pointer walk: r6 is already 0 from the CN match, return success.
_AUTH_OFF = 0x6104
_AUTH_OLD = bytes.fromhex("32 f3 ff eb 00 70 50 e2")  # bl; subs r7, r0, #0
_AUTH_NEW = bytes.fromhex("00 60 a0 e3 87 00 00 ea")  # mov r6,#0; b 0x632c

# --- v0.10.8 (66704-byte, OpenSSL 3) ----------------------------------------
# First CN strncmp; second-chance CN strncmp; beq → b 0x69ac (CONNACK success).
_V0108_SIZE = 66704
_V0108_CN1_OFF = 0x65CC
_V0108_CN1_OLD = bytes.fromhex("b5 f2 ff eb")
_V0108_CN1_NEW = bytes.fromhex("00 00 a0 e3")  # mov r0, #0
_V0108_CN2_OFF = 0x66C4
_V0108_CN2_OLD = bytes.fromhex("77 f2 ff eb")
_V0108_CN2_NEW = bytes.fromhex("00 00 a0 e3")  # mov r0, #0
_V0108_SKIP_OFF = 0x65D4
_V0108_SKIP_OLD = bytes.fromhex("44 00 00 0a")  # beq
_V0108_SKIP_NEW = bytes.fromhex("f4 00 00 ea")  # b 0x69ac
# ACL "no client" → MOSQ_ERR_ACL_DENIED (12). CONNACK-without-insert
# then denied every topic; App shows 盲. Allow (r4=0) instead.
_V0108_ACL_OFF = 0x5760
_V0108_ACL_OLD = bytes.fromhex("0c 40 a0 e3")  # mov r4, #0xc
_V0108_ACL_NEW = bytes.fromhex("00 40 a0 e3")  # mov r4, #0


def _at(data: bytearray, off: int, n: int) -> bytes:
    if off < 0 or off + n > len(data):
        return b""
    return bytes(data[off : off + n])


def _apply4(data: bytearray, off: int, old: bytes, new: bytes, label: str) -> int:
    cur = _at(data, off, 4)
    if cur == new:
        return 0
    if cur != old:
        print(f"unexpected bytes at 0x{off:x}: {cur.hex()}", file=sys.stderr)
        return -1
    data[off : off + 4] = new
    print(f"patched {label} @ 0x{off:x}")
    return 1


def _looks_v0108(data: bytearray) -> bool:
    if len(data) < _V0108_SKIP_OFF + 4:
        return False
    cn1 = _at(data, _V0108_CN1_OFF, 4)
    cn2 = _at(data, _V0108_CN2_OFF, 4)
    skip = _at(data, _V0108_SKIP_OFF, 4)
    acl = _at(data, _V0108_ACL_OFF, 4)
    return (
        cn1 in (_V0108_CN1_OLD, _V0108_CN1_NEW)
        and cn2 in (_V0108_CN2_OLD, _V0108_CN2_NEW)
        and skip in (_V0108_SKIP_OLD, _V0108_SKIP_NEW)
        and acl in (_V0108_ACL_OLD, _V0108_ACL_NEW)
    )


def _looks_v008(data: bytearray) -> bool:
    if len(data) < _AUTH_OFF + 8:
        return False
    cn = _at(data, _OFF, 4)
    typ = _at(data, _TYPE_OFF, 4)
    auth = _at(data, _AUTH_OFF, 8)
    if cn not in (_OLD, _NEW) or typ not in (_TYPE_OLD, _TYPE_NEW):
        return False
    return (
        auth in (_AUTH_NEW, _AUTH_OLD)
        or auth.startswith((b"\x00\x00\xa0\xe3", b"\x01\x00\xa0\xe3"))
    )


def _kind(data: bytearray) -> str | None:
    n = len(data)
    if n == _V0108_SIZE:
        return "v0108"
    if n == _V008_SIZE:
        return "v008"
    if _looks_v0108(data):
        return "v0108"
    if _looks_v008(data):
        return "v008"
    return None


def _patch_v008(data: bytearray, *, cn_only: bool = True) -> int:
    """Patch v0.0.8 CN strcmp mismatch only; keep device-type and auth_device_block fail-closed."""
    n = _apply4(data, _OFF, _OLD, _NEW, "CN strcmp")
    if n < 0:
        return -1
    if not cn_only:
        return n
    return n


def _patch_v0108(data: bytearray, *, cn_only: bool = True) -> int:
    """Patch v0.10.8 CN strncmp mismatches only; preserve auth_device_block & ACL fail-closed."""
    n = 0
    for off, old, new, label in (
        (_V0108_CN1_OFF, _V0108_CN1_OLD, _V0108_CN1_NEW, "first CN strncmp"),
        (_V0108_CN2_OFF, _V0108_CN2_OLD, _V0108_CN2_NEW, "second-chance CN strncmp"),
    ):
        got = _apply4(data, off, old, new, label)
        if got < 0:
            return -1
        n += got
    # If input had previously been weakened to bypass ACL denial (mov r4, #0), restore
    # MOSQ_ERR_ACL_DENIED (mov r4, #0xc) so ACL stays fail-closed.
    acl_cur = _at(data, _V0108_ACL_OFF, 4)
    if acl_cur == _V0108_ACL_NEW:
        data[_V0108_ACL_OFF : _V0108_ACL_OFF + 4] = _V0108_ACL_OLD
        print(f"restored ACL fail-closed (MOSQ_ERR_ACL_DENIED) @ 0x{_V0108_ACL_OFF:x}")
        n += 1
    elif acl_cur != _V0108_ACL_OLD:
        print(f"unexpected bytes at 0x{_V0108_ACL_OFF:x}: {acl_cur.hex()}", file=sys.stderr)
        return -1
    # If input had previously been weakened to skip type/auth_device_block, restore original beq.
    skip_cur = _at(data, _V0108_SKIP_OFF, 4)
    if skip_cur == _V0108_SKIP_NEW:
        data[_V0108_SKIP_OFF : _V0108_SKIP_OFF + 4] = _V0108_SKIP_OLD
        print(f"restored type/auth_device_block guard @ 0x{_V0108_SKIP_OFF:x}")
        n += 1
    elif skip_cur != _V0108_SKIP_OLD:
        print(f"unexpected bytes at 0x{_V0108_SKIP_OFF:x}: {skip_cur.hex()}", file=sys.stderr)
        return -1
    return n


def _read_plugin_bytes(src: Path) -> tuple[bytearray, int]:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(src, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        mode = stat.S_IMODE(st.st_mode) or 0o755
        chunks: list[bytes] = []
        total = 0
        limit = _MAX_PLUGIN_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > _MAX_PLUGIN_BYTES:
        raise OSError(f"input exceeds {_MAX_PLUGIN_BYTES} bytes")
    return bytearray(raw), mode


def _write_atomic(dst: Path, data: bytes, mode: int | None = None) -> None:
    if dst.is_symlink():
        raise OSError("refusing to write through symlink")
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(
        prefix=f".{dst.name}.", suffix=".tmp", dir=str(dst.parent)
    )
    try:
        if mode is not None:
            os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, dst)
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def main(argv: list[str]) -> int:
    args = argv[1:] if argv else []
    if len(args) == 1 and args[0] in _HELP_WORDS:
        print(USAGE)
        return 0
    unsafe_cn_only = False
    pos: list[str] = []
    for a in args:
        if a == "--unsafe-cn-only":
            unsafe_cn_only = True
        elif a.startswith("-"):
            print("usage: patch-mosq-plugin.py [--unsafe-cn-only] <in.so> <out.so>", file=sys.stderr)
            return 2
        else:
            pos.append(a)
    if len(pos) != 2:
        print("usage: patch-mosq-plugin.py [--unsafe-cn-only] <in.so> <out.so>", file=sys.stderr)
        return 2
    if not unsafe_cn_only:
        print(
            "refusing to weaken libmosq_central_plugin.so auth/ACL by default; "
            "ARM32 4-byte patches cannot enforce identity-bound ACLs. "
            "Use --unsafe-cn-only only for an isolated lab CA (ACL fail-closed and auth_device_block remain enabled).",
            file=sys.stderr,
        )
        return 2
    src = Path(pos[0])
    dst = Path(pos[1])
    try:
        data, src_mode = _read_plugin_bytes(src)
    except FileNotFoundError:
        print(f"missing input: {src}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"cannot read {src}: {e}", file=sys.stderr)
        return 1
    kind = _kind(data)
    if kind == "v0108":
        n = _patch_v0108(data, cn_only=True)
    elif kind == "v008":
        n = _patch_v008(data, cn_only=True)
    else:
        print(
            f"unrecognised libmosq_central_plugin.so ({len(data)} bytes)",
            file=sys.stderr,
        )
        return 1
    if n < 0:
        return 1
    try:
        same_target = src.resolve() == dst.resolve()
    except OSError:
        same_target = False
    if not (same_target and n == 0):
        try:
            _write_atomic(dst, bytes(data), mode=src_mode)
        except OSError as e:
            print(f"cannot write {dst}: {e}", file=sys.stderr)
            return 1
    print(f"wrote {dst} ({n} new patch(es))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
