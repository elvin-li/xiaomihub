#!/usr/bin/env python3
"""ABI-adaptive native replacement for vendor `property_service`.

Implements the AOSP/Xiaomi `prop_area` shared-memory trie (`/tmp/__properties__`)
and Unix stream command listener (`/tmp/property_service`) inside PID 1, removing
the ~4.1 MiB PSS `qemu-arm /usr/bin/property_service` process while preserving
100% compatibility with vendor C/C++ services and `mgetprop`/`msetprop`.

At startup (or after an OTA update changes `libmiio_prop.so`), a two-layer ABI
probe inspects `libmiio_prop.so` symbols/layout and optionally sniffs a live
`msetprop` request on the Unix socket to adapt constants automatically; if any
protocol invariant mismatches or a live round-trip check fails, it caches the
incompatibility and falls back cleanly to spawning chroot `property_service`.
"""
from __future__ import annotations

import contextlib
import ctypes
from dataclasses import dataclass
import hashlib
import mmap
import os
from pathlib import Path
import platform
import re
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[2])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import flush_all, write_line
from net import tcp_splice, wake_loop
import runtime
import safeio

SERVICE_NAME = "mipsProperty"

_DEFAULT_MAGIC = 0x504F5250  # "PROP"
_DEFAULT_VERSION = 0xFC6ED0AB
_DEFAULT_HEADER_SIZE = 128
_DEFAULT_PA_SIZE = 131072
_DEFAULT_BT_HEADER_SIZE = 20
_DEFAULT_PROP_NAME_MAX = 64
_DEFAULT_PROP_VAL_MAX = 512
_DEFAULT_SERIAL_SHIFT = 24
_DEFAULT_CMD_SETPROP = 1
_DEFAULT_SHM_PATH = "/tmp/__properties__"
_DEFAULT_SOCK_PATH = "/tmp/property_service"

_ELF_MAX_BYTES = 2 * 1024 * 1024
_PLATFORM_CONF_MAX_BYTES = 64 * 1024
_PERSIST_JSON_MAX_BYTES = 256 * 1024
_ABI_CACHE_MAX_BYTES = 16 * 1024
_MAX_WIRE_SNIFF_BYTES = 8192
_MAX_ACTIVE_CLIENTS = 32
_CLIENT_IDLE_TIMEOUT_S = 2.0
_FUTEX_WAIT_WAKE = 1
_FUTEX_MAX_WAITERS = 0x7FFFFFFF

_DC_SLOTS = runtime.DC_SLOTS

_NR_FUTEX_BY_ARCH: dict[str, int] = {
    "aarch64": 98,
    "arm64": 98,
    "x86_64": 202,
    "amd64": 202,
    "armv7l": 240,
    "armv7": 240,
    "armv8l": 240,
    "arm": 240,
    "i386": 240,
    "i686": 240,
}

_SAFE_CHROOT_PATH_RE = re.compile(r"^/(?:tmp|run|var/run|dev)/[A-Za-z0-9_./-]{1,96}$")
_SHM_PATH_SCAN_RE = re.compile(rb"/(?:tmp|run|var/run|dev)/[A-Za-z0-9_./-]*__properties__[A-Za-z0-9_.-]*")
_SOCK_PATH_SCAN_RE = re.compile(rb"/(?:tmp|run|var/run|dev)/[A-Za-z0-9_./-]*property_service[A-Za-z0-9_.-]*")
_MGETPROP_LINE_RE = re.compile(r"^\[([^\]]+)\]: \[(.*)\]$")

_LIBC_LOCK = threading.Lock()
_LIBC_READY = False
_LIBC_OBJ: object | None = None
_LIBC_NR_FUTEX: int | None = None


def log(msg: str) -> None:
    write_line(sys.stderr, f"[mips-prop] {msg}\n")


def _get_futex_syscall() -> tuple[object | None, int | None]:
    """Return `(libc, __NR_futex)` on Linux when `libc.syscall` is available."""
    global _LIBC_READY, _LIBC_OBJ, _LIBC_NR_FUTEX
    if _LIBC_READY:
        return _LIBC_OBJ, _LIBC_NR_FUTEX
    with _LIBC_LOCK:
        if _LIBC_READY:
            return _LIBC_OBJ, _LIBC_NR_FUTEX
        libc = None
        nr = None
        if sys.platform.startswith("linux"):
            arch = platform.machine().lower()
            nr = _NR_FUTEX_BY_ARCH.get(arch)
            if nr is not None:
                try:
                    cand = ctypes.CDLL(None, use_errno=False)
                    if hasattr(cand, "syscall"):
                        cand.syscall.restype = ctypes.c_long
                        libc = cand
                    else:
                        nr = None
                except OSError:
                    nr = None
        _LIBC_OBJ = libc
        _LIBC_NR_FUTEX = nr
        _LIBC_READY = True
        return _LIBC_OBJ, _LIBC_NR_FUTEX


def _store_u32(mm: mmap.mmap, offset: int, value: int) -> None:
    """Write a little-endian uint32 atomically without holding a lingering mmap view."""
    cell = ctypes.c_uint32.from_buffer(mm, offset)
    try:
        cell.value = value & 0xFFFFFFFF
    finally:
        del cell


def _load_u32(mm: mmap.mmap, offset: int) -> int:
    """Read a little-endian uint32 directly from mmap storage."""
    return struct.unpack_from("<I", mm, offset)[0]


def _futex_wake(base_addr: int, offset: int) -> None:
    """Wake processes blocked in `__futex_wait` on an updated `prop_info` or area serial."""
    if base_addr <= 0:
        return
    libc, nr = _get_futex_syscall()
    if libc is None or nr is None:
        return
    with contextlib.suppress(Exception):
        libc.syscall(  # type: ignore[attr-defined]
            ctypes.c_long(nr),
            ctypes.c_void_p(base_addr + offset),
            ctypes.c_int(_FUTEX_WAIT_WAKE),
            ctypes.c_int(_FUTEX_MAX_WAITERS),
            ctypes.c_void_p(0),
            ctypes.c_void_p(0),
            ctypes.c_int(0),
        )


def _confined_rootfs_path(rootfs: Path, inner_path: str) -> Path | None:
    """Resolve a chroot path (`/...`) safely inside `rootfs`, rejecting traversal."""
    if not inner_path.startswith("/") or "\x00" in inner_path:
        return None
    parts = [p for p in Path(inner_path.lstrip("/")).parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    root_real = Path(os.path.realpath(rootfs))
    cand = Path(os.path.realpath(root_real.joinpath(*parts)))
    if cand != root_real and root_real not in cand.parents:
        return None
    return cand


@dataclass(frozen=True, **_DC_SLOTS)
class PropertyAbiSpec:
    """Wire & shared-memory ABI parameters for `libmiio_prop.so` / `property_service`."""

    magic: int = _DEFAULT_MAGIC
    version: int = _DEFAULT_VERSION
    header_size: int = _DEFAULT_HEADER_SIZE
    pa_size: int = _DEFAULT_PA_SIZE
    bt_header_size: int = _DEFAULT_BT_HEADER_SIZE
    prop_name_max: int = _DEFAULT_PROP_NAME_MAX
    prop_value_max: int = _DEFAULT_PROP_VAL_MAX
    prop_info_val_offset: int = 4
    prop_info_name_offset: int = 4 + _DEFAULT_PROP_VAL_MAX
    serial_len_shift: int = _DEFAULT_SERIAL_SHIFT
    cmd_setprop: int = _DEFAULT_CMD_SETPROP
    msg_name_offset: int = 4
    msg_value_offset: int = 4 + _DEFAULT_PROP_NAME_MAX
    msg_size: int = 4 + _DEFAULT_PROP_NAME_MAX + _DEFAULT_PROP_VAL_MAX
    shm_path: str = _DEFAULT_SHM_PATH
    sock_path: str = _DEFAULT_SOCK_PATH
    source: str = "default"

    @property
    def pa_data_size(self) -> int:
        return self.pa_size - self.header_size

    @property
    def serial_len_mask(self) -> int:
        return (1 << (32 - self.serial_len_shift)) - 1

    @property
    def serial_ver_mask(self) -> int:
        return (1 << self.serial_len_shift) - 1

    def validate(self) -> tuple[bool, str]:
        if self.magic == 0 or self.version == 0:
            return False, "invalid magic/version"
        if self.header_size != 128 or self.bt_header_size != 20:
            return False, f"unsupported header layout ({self.header_size}, {self.bt_header_size})"
        if not (4096 <= self.pa_size <= 4 * 1024 * 1024) or (self.pa_size % 4) != 0:
            return False, f"invalid pa_size={self.pa_size}"
        if not (16 <= self.prop_name_max <= 512):
            return False, f"invalid prop_name_max={self.prop_name_max}"
        if not (32 <= self.prop_value_max <= 4096):
            return False, f"invalid prop_value_max={self.prop_value_max}"
        if self.prop_info_val_offset != 4:
            return False, f"invalid prop_info_val_offset={self.prop_info_val_offset}"
        if self.prop_info_name_offset != 4 + self.prop_value_max:
            return False, (
                f"prop_info_name_offset={self.prop_info_name_offset} != 4+{self.prop_value_max}"
            )
        if not (16 <= self.serial_len_shift <= 24):
            return False, f"unsupported serial_len_shift={self.serial_len_shift}"
        if self.msg_name_offset != 4:
            return False, f"unsupported msg_name_offset={self.msg_name_offset}"
        if self.msg_value_offset != 4 + self.prop_name_max:
            return False, f"msg_value_offset={self.msg_value_offset} != 4+{self.prop_name_max}"
        if self.msg_size != self.msg_value_offset + self.prop_value_max:
            return False, f"msg_size={self.msg_size} mismatch"
        if not _SAFE_CHROOT_PATH_RE.fullmatch(self.shm_path) or ".." in Path(self.shm_path).parts:
            return False, f"unsafe shm_path={self.shm_path!r}"
        if not _SAFE_CHROOT_PATH_RE.fullmatch(self.sock_path) or ".." in Path(self.sock_path).parts:
            return False, f"unsafe sock_path={self.sock_path!r}"
        return True, ""

    def to_dict(self) -> dict[str, object]:
        return {
            "magic": self.magic,
            "version": self.version,
            "header_size": self.header_size,
            "pa_size": self.pa_size,
            "bt_header_size": self.bt_header_size,
            "prop_name_max": self.prop_name_max,
            "prop_value_max": self.prop_value_max,
            "prop_info_val_offset": self.prop_info_val_offset,
            "prop_info_name_offset": self.prop_info_name_offset,
            "serial_len_shift": self.serial_len_shift,
            "cmd_setprop": self.cmd_setprop,
            "msg_name_offset": self.msg_name_offset,
            "msg_value_offset": self.msg_value_offset,
            "msg_size": self.msg_size,
            "shm_path": self.shm_path,
            "sock_path": self.sock_path,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, object]) -> PropertyAbiSpec:
        name_max = int(raw.get("prop_name_max", _DEFAULT_PROP_NAME_MAX))  # type: ignore[arg-type]
        val_max = int(raw.get("prop_value_max", _DEFAULT_PROP_VAL_MAX))  # type: ignore[arg-type]
        return cls(
            magic=int(raw.get("magic", _DEFAULT_MAGIC)),  # type: ignore[arg-type]
            version=int(raw.get("version", _DEFAULT_VERSION)),  # type: ignore[arg-type]
            header_size=int(raw.get("header_size", _DEFAULT_HEADER_SIZE)),  # type: ignore[arg-type]
            pa_size=int(raw.get("pa_size", _DEFAULT_PA_SIZE)),  # type: ignore[arg-type]
            bt_header_size=int(raw.get("bt_header_size", _DEFAULT_BT_HEADER_SIZE)),  # type: ignore[arg-type]
            prop_name_max=name_max,
            prop_value_max=val_max,
            prop_info_val_offset=int(raw.get("prop_info_val_offset", 4)),  # type: ignore[arg-type]
            prop_info_name_offset=int(raw.get("prop_info_name_offset", 4 + val_max)),  # type: ignore[arg-type]
            serial_len_shift=int(raw.get("serial_len_shift", _DEFAULT_SERIAL_SHIFT)),  # type: ignore[arg-type]
            cmd_setprop=int(raw.get("cmd_setprop", _DEFAULT_CMD_SETPROP)),  # type: ignore[arg-type]
            msg_name_offset=int(raw.get("msg_name_offset", 4)),  # type: ignore[arg-type]
            msg_value_offset=int(raw.get("msg_value_offset", 4 + name_max)),  # type: ignore[arg-type]
            msg_size=int(raw.get("msg_size", 4 + name_max + val_max)),  # type: ignore[arg-type]
            shm_path=str(raw.get("shm_path", _DEFAULT_SHM_PATH)),
            sock_path=str(raw.get("sock_path", _DEFAULT_SOCK_PATH)),
            source=str(raw.get("source", "default")),
        )


def _decode_arm_imm12(imm12: int) -> int:
    """Decode ARM32 modified immediate constant (`rot:4 | imm8:8`)."""
    rot = ((imm12 >> 8) & 0xF) * 2
    imm8 = imm12 & 0xFF
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end < 0:
        end = len(blob)
    return blob[offset:end].decode("ascii", "replace")


def _extract_magic_version(blob: bytes) -> tuple[int, int] | None:
    """Locate little-endian `PROP` magic followed by the property area `version` word."""
    marker = struct.pack("<I", _DEFAULT_MAGIC)
    pos = 0
    while True:
        idx = blob.find(marker, pos)
        if idx < 0:
            return None
        if (idx % 4) == 0 and idx + 8 <= len(blob):
            ver = struct.unpack_from("<I", blob, idx + 4)[0]
            if ver not in (0, 0xFFFFFFFF):
                return _DEFAULT_MAGIC, ver
        pos = idx + 1


def inspect_libmiio_prop_elf(elf_bytes: bytes) -> dict[str, object] | None:
    """Inspect `libmiio_prop.so` ELF sections, symbols, paths, and ARM32 ABI constants.

    Returns `None` if `elf_bytes` is not a valid little-endian ELF or lacks the core
    Bionic property symbols (`__system_properties_init`, `__system_property_read`,
    `__system_property_set`). Non-ARM32 ELFs still return symbols/paths/magic/version.
    """
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF":
        return None
    ei_class = elf_bytes[4]
    ei_data = elf_bytes[5]
    if ei_data != 1 or ei_class not in (1, 2):
        return None

    if ei_class == 1:
        _e_type, e_machine, _ver, _entry, _phoff, e_shoff = struct.unpack_from("<HHIIII", elf_bytes, 16)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_bytes, 46)
        sh_fmt = "<10I"
        sym_fmt = "<IIIBBH"
        min_shsz = 40
        min_symsz = 16
    else:
        _e_type, e_machine, _ver, _entry, _phoff, e_shoff = struct.unpack_from("<HHIQQQ", elf_bytes, 16)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_bytes, 58)
        sh_fmt = "<IIQQQQIIQQ"
        sym_fmt = "<IBBHQQ"
        min_shsz = 64
        min_symsz = 24

    if e_shoff <= 0 or e_shnum <= 0 or e_shentsize < min_shsz:
        return None
    if e_shoff + e_shnum * e_shentsize > len(elf_bytes):
        return None

    shdrs: list[tuple[int, ...]] = [
        struct.unpack_from(sh_fmt, elf_bytes, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    if e_shstrndx >= len(shdrs):
        return None

    shstr_off = shdrs[e_shstrndx][4]
    shstr_sz = shdrs[e_shstrndx][5]
    if shstr_off + shstr_sz > len(elf_bytes):
        return None

    # Map symbol -> (file_offset, size)
    sym_map: dict[str, tuple[int, int]] = {}
    for sh in shdrs:
        sec_name = _read_cstr(elf_bytes, shstr_off + sh[0])
        if sec_name not in (".dynsym", ".symtab"):
            continue
        str_idx = sh[6] if ei_class == 1 else sh[6]
        if str_idx >= len(shdrs):
            continue
        str_off = shdrs[str_idx][4]
        sym_off = sh[4]
        sym_sz = sh[5]
        entsize = sh[9] or min_symsz
        if sym_off + sym_sz > len(elf_bytes):
            continue
        count = sym_sz // entsize
        for j in range(count):
            fields = struct.unpack_from(sym_fmt, elf_bytes, sym_off + j * entsize)
            if ei_class == 1:
                st_name, st_val, st_size, _info, _other, st_shndx = fields
            else:
                st_name, _info, _other, st_shndx, st_val, st_size = fields
            if st_shndx == 0 or st_shndx >= len(shdrs) or st_val == 0:
                continue
            target_sh = shdrs[st_shndx]
            file_off = st_val - target_sh[3] + target_sh[4]
            if 0 <= file_off < len(elf_bytes):
                sym_name = _read_cstr(elf_bytes, str_off + st_name)
                if sym_name and sym_name not in sym_map:
                    sym_map[sym_name] = (int(file_off), int(st_size))

    required = ("__system_properties_init", "__system_property_read", "__system_property_set")
    if any(name not in sym_map for name in required):
        return None

    out: dict[str, object] = {"symbols_ok": True}

    shm_hits = _SHM_PATH_SCAN_RE.findall(elf_bytes)
    if shm_hits:
        shm_cand = shm_hits[0].decode("ascii", "replace")
        if _SAFE_CHROOT_PATH_RE.fullmatch(shm_cand):
            out["shm_path"] = shm_cand
    sock_hits = _SOCK_PATH_SCAN_RE.findall(elf_bytes)
    if sock_hits:
        sock_cand = sock_hits[0].decode("ascii", "replace")
        if _SAFE_CHROOT_PATH_RE.fullmatch(sock_cand):
            out["sock_path"] = sock_cand

    init_off, init_sz = sym_map["__system_properties_init"]
    if init_sz > 0:
        init_blob = elf_bytes[init_off:min(len(elf_bytes), init_off + init_sz + 32)]
        mv = _extract_magic_version(init_blob)
        if mv is not None:
            out["magic"], out["version"] = mv

    # Decode ARM32 instructions (e_machine == 40) when not Thumb-mode (bit 0 clear)
    if ei_class == 1 and e_machine == 40:
        if (init_off & 1) == 0 and init_sz >= 32:
            init_words = struct.unpack_from(f"<{init_sz // 4}I", elf_bytes, init_off)
            for w in init_words:
                # SUB Rd, Rn, #imm12: cond=AL(E), op=001_0010 (0x02400000)
                if (w & 0x0FE00000) == 0x02400000:
                    imm = _decode_arm_imm12(w & 0xFFF)
                    if imm in (64, 128, 256):
                        out["header_size"] = imm
                        break

        if "__system_property_area_init" in sym_map:
            area_off, area_sz = sym_map["__system_property_area_init"]
            if (area_off & 1) == 0 and area_sz >= 32 and area_off + area_sz <= len(elf_bytes):
                area_words = struct.unpack_from(f"<{area_sz // 4}I", elf_bytes, area_off)
                for w in area_words:
                    # MOV Rd, #imm12: 0x03A00000
                    if (w & 0x0FEF0000) == 0x03A00000:
                        imm = _decode_arm_imm12(w & 0xFFF)
                        if 4096 <= imm <= 4 * 1024 * 1024 and (imm & 0xFFF) == 0:
                            out["pa_size"] = imm
                            break

        read_off, read_sz = sym_map["__system_property_read"]
        if (read_off & 1) == 0 and read_sz >= 16 and read_off + read_sz <= len(elf_bytes):
            read_words = struct.unpack_from(f"<{read_sz // 4}I", elf_bytes, read_off)
            for w in read_words:
                # LSR Rd, Rm, #shift (MOV Rd, Rm, LSR #shift): bits[27:20]=0x1A, bits[6:4]=0b010
                if (w & 0x0FEF0070) == 0x01A00020:
                    shift = (w >> 7) & 0x1F
                    if 16 <= shift <= 24:
                        out["serial_len_shift"] = shift
                # ADD Rd, Rn, #imm12: 0x02800000
                elif (w & 0x0FE00000) == 0x02800000:
                    imm = _decode_arm_imm12(w & 0xFFF)
                    if 36 <= imm <= 4100:
                        out["prop_info_name_offset"] = imm

        set_off, set_sz = sym_map["__system_property_set"]
        if (set_off & 1) == 0 and set_sz >= 32 and set_off + set_sz <= len(elf_bytes):
            set_words = struct.unpack_from(f"<{set_sz // 4}I", elf_bytes, set_off)
            cmps: list[int] = []
            send_sizes: list[int] = []
            cmd_cands: list[int] = []
            for idx, w in enumerate(set_words):
                # CMP Rn, #imm12: 0x03500000
                if (w & 0x0FF00000) == 0x03500000:
                    imm = _decode_arm_imm12(w & 0xFFF)
                    cmps.append(imm)
                # MOV R2, #imm12: rd == 2 -> bits[15:12] == 2
                elif (w & 0x0FEFF000) == 0x03A02000:
                    imm = _decode_arm_imm12(w & 0xFFF)
                    if 64 <= imm <= 8192:
                        send_sizes.append(imm)
                # MOV R7/Rn, #cmd followed shortly by STR Rn, [SP, #off] or similar
                elif (w & 0x0FEF0000) == 0x03A00000:
                    rd = (w >> 12) & 0xF
                    imm = _decode_arm_imm12(w & 0xFFF)
                    if 1 <= imm <= 16 and rd not in (0, 1, 2):
                        # Look ahead for STR with imm >= 0x40 matching msg stack base
                        for ahead in set_words[idx + 1:min(len(set_words), idx + 6)]:
                            if (ahead & 0x0F500000) == 0x05000000 and ((ahead >> 12) & 0xF) == rd and ((ahead >> 16) & 0xF) == 13:
                                cmd_cands.append(imm)
                                break
            name_max = next((c + 1 for c in cmps if 15 <= c <= 511), None)
            val_max = next((c for c in cmps if 32 <= c <= 4096 and (name_max is None or c != name_max - 1)), None)
            if name_max is not None:
                out["prop_name_max"] = name_max
                out["msg_value_offset"] = 4 + name_max
            if val_max is not None:
                out["prop_value_max"] = val_max
            if send_sizes and name_max is not None and val_max is not None:
                expected_sz = 4 + name_max + val_max
                if expected_sz in send_sizes:
                    out["msg_size"] = expected_sz
            if cmd_cands:
                out["cmd_setprop"] = cmd_cands[0]

    return out


def sniff_wire_abi(
    rootfs: Path,
    sock_rel: str,
    chroot_env: dict[str, str],
    *,
    timeout_s: float = 3.0,
) -> dict[str, object] | None:
    """Capture one live `msetprop` frame on an ephemeral Unix socket to learn exact wire offsets."""
    sock_file = _confined_rootfs_path(rootfs, sock_rel)
    if sock_file is None:
        return None
    mset = rootfs / "usr" / "bin" / "msetprop"
    if not mset.is_file() or os.geteuid() != 0:
        return None

    probe_name = "_xh.abi.probe"
    probe_val = "xh_abi_val_7f3a9c"
    probe_name_b = probe_name.encode("ascii") + b"\x00"
    probe_val_b = probe_val.encode("ascii") + b"\x00"

    sock_file.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        sock_file.unlink()

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    captured = bytearray()
    proc: subprocess.Popen | None = None
    try:
        srv.bind(str(sock_file))
        os.chmod(sock_file, 0o666)
        srv.listen(4)
        srv.setblocking(False)

        proc = subprocess.Popen(
            ["chroot", str(rootfs), "/usr/bin/msetprop", probe_name, probe_val],
            env=chroot_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        deadline = time.monotonic() + timeout_s
        sel = selectors.DefaultSelector()
        try:
            sel.register(srv, selectors.EVENT_READ)
            conn: socket.socket | None = None
            idle_until: float | None = None
            while True:
                now = time.monotonic()
                if now >= deadline:
                    break
                wait_t = deadline - now
                if idle_until is not None:
                    if now >= idle_until:
                        break
                    wait_t = min(wait_t, idle_until - now)
                events = sel.select(timeout=max(0.01, wait_t))
                if not events:
                    if conn is not None and captured:
                        break
                    continue
                for key, _mask in events:
                    if key.fileobj is srv and conn is None:
                        try:
                            conn, _addr = srv.accept()
                            conn.setblocking(False)
                            sel.register(conn, selectors.EVENT_READ)
                            idle_until = time.monotonic() + 0.5
                        except OSError:
                            conn = None
                    elif conn is not None and key.fileobj is conn:
                        try:
                            chunk = conn.recv(_MAX_WIRE_SNIFF_BYTES - len(captured))
                        except BlockingIOError:
                            continue
                        except OSError:
                            chunk = b""
                        if not chunk:
                            deadline = 0.0
                            break
                        captured.extend(chunk)
                        idle_until = time.monotonic() + 0.15
                        if len(captured) >= _MAX_WIRE_SNIFF_BYTES:
                            deadline = 0.0
                            break
            if conn is not None:
                with contextlib.suppress(OSError):
                    conn.close()
        finally:
            with contextlib.suppress(Exception):
                sel.close()
    except OSError:
        return None
    finally:
        if proc is not None:
            with contextlib.suppress(Exception):
                proc.wait(timeout=1.0)
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=1.0)
        with contextlib.suppress(OSError):
            srv.close()
        with contextlib.suppress(OSError):
            sock_file.unlink()

    return parse_wire_sniff_packet(bytes(captured), probe_name_b=probe_name_b, probe_val_b=probe_val_b)


def parse_wire_sniff_packet(
    pkt: bytes,
    *,
    probe_name_b: bytes = b"_xh.abi.probe\x00",
    probe_val_b: bytes = b"xh_abi_val_7f3a9c\x00",
) -> dict[str, object] | None:
    """Infer exact `prop_msg` offsets and struct sizes from a captured probe frame."""
    if len(pkt) < 64 or len(pkt) > _MAX_WIRE_SNIFF_BYTES:
        return None
    name_off = pkt.find(probe_name_b)
    val_off = pkt.find(probe_val_b)
    if name_off != 4 or val_off <= name_off:
        return None
    name_max = val_off - name_off
    val_max = len(pkt) - val_off
    if not (16 <= name_max <= 512) or not (32 <= val_max <= 4096):
        return None
    cmd_setprop = struct.unpack_from("<I", pkt, 0)[0]
    if cmd_setprop == 0:
        return None
    return {
        "cmd_setprop": cmd_setprop,
        "msg_name_offset": name_off,
        "prop_name_max": name_max,
        "msg_value_offset": val_off,
        "prop_value_max": val_max,
        "msg_size": len(pkt),
        "prop_info_name_offset": 4 + val_max,
    }


def _find_libmiio_prop(rootfs: Path) -> Path | None:
    lib_dir = _confined_rootfs_path(rootfs, "/usr/lib")
    if lib_dir is None or not lib_dir.is_dir():
        return None
    for name in ("libmiio_prop.so", "libmiio_prop.so.1"):
        cand = lib_dir / name
        if cand.is_file():
            return cand
    for cand in sorted(lib_dir.glob("libmiio_prop.so.*")):
        if cand.is_file():
            return cand
    return None


def _fingerprint_abi_inputs(rootfs: Path) -> str:
    h = hashlib.sha256()
    lib_path = _find_libmiio_prop(rootfs)
    if lib_path is not None:
        raw = safeio.read_bytes_capped(lib_path, _ELF_MAX_BYTES, follow_symlinks=True)
        if raw is not None:
            h.update(b"lib:")
            h.update(hashlib.sha256(raw).digest())
    for tool in ("mgetprop", "msetprop"):
        tp = _confined_rootfs_path(rootfs, f"/usr/bin/{tool}")
        if tp is not None:
            raw_t = safeio.read_bytes_capped(tp, _ELF_MAX_BYTES, follow_symlinks=True)
            if raw_t is not None:
                h.update(tool.encode("ascii"))
                h.update(hashlib.sha256(raw_t).digest())
    return h.hexdigest()


class PropArea:
    """In-memory-mapped AOSP/Xiaomi `prop_area` trie writer and O(1) mirror."""

    __slots__ = ("abi", "shm_file", "_lock", "_mm", "_base_addr", "_props", "_closed")

    def __init__(self, rootfs: Path, abi: PropertyAbiSpec) -> None:
        self.abi = abi
        target = _confined_rootfs_path(rootfs, abi.shm_path)
        if target is None:
            raise ValueError(f"unsafe shm_path: {abi.shm_path!r}")
        self.shm_file = target
        self._lock = threading.Lock()
        self._mm: mmap.mmap | None = None
        self._base_addr = 0
        self._props: dict[str, str] = {}
        self._closed = False

    def open(self) -> None:
        ok, reason = self.abi.validate()
        if not ok:
            raise ValueError(f"invalid ABI spec: {reason}")
        with self._lock:
            self.shm_file.parent.mkdir(parents=True, exist_ok=True)
            # Recreate cleanly so stale/unclean shm state from earlier runs never lingers
            with contextlib.suppress(OSError):
                self.shm_file.unlink()
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.shm_file, flags, 0o644)
            try:
                os.fchmod(fd, 0o644)
                os.ftruncate(fd, self.abi.pa_size)
                mm = mmap.mmap(fd, self.abi.pa_size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
            finally:
                os.close(fd)
            # Explicit zeroing ensures trie nodes start clean
            mm[:] = b"\x00" * self.abi.pa_size
            base_addr = 0
            try:
                anchor = ctypes.c_char.from_buffer(mm, 0)
                base_addr = ctypes.addressof(anchor)
                del anchor
            except Exception:
                base_addr = 0
            _store_u32(mm, 0, self.abi.bt_header_size)
            _store_u32(mm, 4, 0)
            _store_u32(mm, 8, self.abi.magic)
            _store_u32(mm, 12, self.abi.version)
            self._mm = mm
            self._base_addr = base_addr
            self._props.clear()
            self._closed = False

    def close(self) -> None:
        with self._lock:
            self._closed = True
            mm = self._mm
            self._mm = None
            self._base_addr = 0
        if mm is not None:
            with contextlib.suppress(OSError, ValueError):
                mm.flush()
            with contextlib.suppress(BufferError, OSError, ValueError):
                mm.close()

    def get(self, name: str) -> str | None:
        with self._lock:
            return self._props.get(name)

    def snapshot(self) -> dict[str, str]:
        with self._lock:
            return dict(self._props)

    @staticmethod
    def _cmp_prop_name(seg_b: bytes, node_name_b: bytes) -> int:
        if len(seg_b) < len(node_name_b):
            return -1
        if len(seg_b) > len(node_name_b):
            return 1
        if seg_b < node_name_b:
            return -1
        if seg_b > node_name_b:
            return 1
        return 0

    def _alloc_locked(self, mm: mmap.mmap, byte_count: int) -> int | None:
        used = _load_u32(mm, 0)
        new_used = used + byte_count
        if new_used > self.abi.pa_data_size:
            return None
        _store_u32(mm, 0, new_used)
        return used

    def _new_bt_node_locked(self, mm: mmap.mmap, seg_b: bytes, parent_slot_abs_off: int) -> int | None:
        needed = (self.abi.bt_header_size + len(seg_b) + 1 + 3) & ~3
        rel_off = self._alloc_locked(mm, needed)
        if rel_off is None:
            return None
        abs_off = self.abi.header_size + rel_off
        mm[abs_off:abs_off + needed] = b"\x00" * needed
        mm[abs_off + self.abi.bt_header_size:abs_off + self.abi.bt_header_size + len(seg_b)] = seg_b
        mm[abs_off] = len(seg_b) & 0xFF
        _store_u32(mm, parent_slot_abs_off, rel_off)
        return rel_off

    def _new_prop_info_locked(
        self,
        mm: mmap.mmap,
        name_b: bytes,
        val_b: bytes,
        bt_rel_off: int,
    ) -> int | None:
        needed = (self.abi.prop_info_name_offset + len(name_b) + 1 + 3) & ~3
        rel_off = self._alloc_locked(mm, needed)
        if rel_off is None:
            return None
        abs_off = self.abi.header_size + rel_off
        mm[abs_off:abs_off + needed] = b"\x00" * needed
        name_dst = abs_off + self.abi.prop_info_name_offset
        mm[name_dst:name_dst + len(name_b)] = name_b
        val_dst = abs_off + self.abi.prop_info_val_offset
        mm[val_dst:val_dst + len(val_b)] = val_b
        serial = (len(val_b) & self.abi.serial_len_mask) << self.abi.serial_len_shift
        _store_u32(mm, abs_off, serial)
        # Publish prop_info offset into leaf bt.prop slot after node payload is ready
        _store_u32(mm, self.abi.header_size + bt_rel_off + 4, rel_off)
        return rel_off

    def _find_or_create_bt_locked(
        self, mm: mmap.mmap, name_b: bytes, *, create: bool
    ) -> int | None:
        segments = name_b.split(b".")
        if not segments or any(not seg or len(seg) > 255 for seg in segments):
            return None

        cur_rel = 0
        for seg in segments:
            abs_cur = self.abi.header_size + cur_rel
            child_rel = _load_u32(mm, abs_cur + 16)
            if child_rel == 0:
                if not create:
                    return None
                child_rel = self._new_bt_node_locked(mm, seg, abs_cur + 16)
                if child_rel is None:
                    return None

            node_rel = child_rel
            while True:
                abs_node = self.abi.header_size + node_rel
                nlen = mm[abs_node]
                node_name_off = abs_node + self.abi.bt_header_size
                node_name = mm[node_name_off:node_name_off + nlen]
                cmp_res = self._cmp_prop_name(seg, node_name)
                if cmp_res == 0:
                    cur_rel = node_rel
                    break
                slot_off = abs_node + (8 if cmp_res < 0 else 12)
                nxt_rel = _load_u32(mm, slot_off)
                if nxt_rel == 0:
                    if not create:
                        return None
                    new_rel = self._new_bt_node_locked(mm, seg, slot_off)
                    if new_rel is None:
                        return None
                    cur_rel = new_rel
                    break
                node_rel = nxt_rel
        return cur_rel

    def set(self, name: str, value: str, *, allow_ro: bool = False) -> bool:
        """Insert or update `name=value` inside the trie and wake blocked futex waiters."""
        if not isinstance(name, str) or not isinstance(value, str):
            return False
        if not allow_ro and name.startswith("ro."):
            return False
        name_b = name.encode("utf-8", "strict")
        val_b = value.encode("utf-8", "strict")
        if not name_b or len(name_b) >= self.abi.prop_name_max:
            return False
        if len(val_b) >= self.abi.prop_value_max:
            return False
        if b"\x00" in name_b or b"\x00" in val_b:
            return False

        with self._lock:
            mm = self._mm
            if mm is None or self._closed:
                return False
            bt_rel = self._find_or_create_bt_locked(mm, name_b, create=True)
            if bt_rel is None:
                return False
            bt_abs = self.abi.header_size + bt_rel
            pi_rel = _load_u32(mm, bt_abs + 4)
            if pi_rel == 0:
                if self._new_prop_info_locked(mm, name_b, val_b, bt_rel) is None:
                    return False
                pa_ser = _load_u32(mm, 4)
                _store_u32(mm, 4, (pa_ser + 1) & 0xFFFFFFFF)
                _futex_wake(self._base_addr, 4)
            else:
                pi_abs = self.abi.header_size + pi_rel
                cur_ser = _load_u32(mm, pi_abs)
                dirty = cur_ser | 1
                _store_u32(mm, pi_abs, dirty)
                val_dst = pi_abs + self.abi.prop_info_val_offset
                mm[val_dst:val_dst + self.abi.prop_value_max] = (
                    val_b + b"\x00" * (self.abi.prop_value_max - len(val_b))
                )
                new_ser = ((dirty + 1) & self.abi.serial_ver_mask) | (
                    (len(val_b) & self.abi.serial_len_mask) << self.abi.serial_len_shift
                )
                _store_u32(mm, pi_abs, new_ser)
                _futex_wake(self._base_addr, pi_abs)
                pa_ser = _load_u32(mm, 4)
                _store_u32(mm, 4, (pa_ser + 1) & 0xFFFFFFFF)
                _futex_wake(self._base_addr, 4)
            self._props[name] = value
            return True


def migrate_legacy_persist_db(
    rootfs: Path,
    data_dir: Path,
    chroot_env: dict[str, str],
) -> bool:
    """One-time migration from `persist.db` (UnQLite) to `persist.json` (`0600`)."""
    prop_dir = data_dir / "local" / "miio_prop"
    json_path = prop_dir / "persist.json"
    db_path = prop_dir / "persist.db"
    if json_path.is_file() or not db_path.is_file():
        return False
    prop_bin = rootfs / "usr" / "bin" / "property_service"
    mget = rootfs / "usr" / "bin" / "mgetprop"
    if not prop_bin.is_file() or not mget.is_file() or os.geteuid() != 0:
        return False

    log("migrating persist.db -> persist.json via one-shot property_service dump")
    proc: subprocess.Popen | None = None
    migrated: dict[str, str] = {}
    try:
        proc = subprocess.Popen(
            ["chroot", str(rootfs), "/usr/bin/property_service", "-l", "/etc/platform.conf", "-d", "/data/local/miio_prop/"],
            env=chroot_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 4.0
        ready = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            r = subprocess.run(
                ["chroot", str(rootfs), "/usr/bin/mgetprop", "ro.sys.model"],
                env=chroot_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
                check=False,
            )
            if r.returncode == 0 and r.stdout.strip():
                ready = True
                break
            time.sleep(0.1)
        if not ready:
            return False
        dump = subprocess.run(
            ["chroot", str(rootfs), "/usr/bin/mgetprop"],
            env=chroot_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
            check=False,
        )
        if dump.returncode != 0:
            return False
        for line in dump.stdout.decode("utf-8", "replace").splitlines():
            m = _MGETPROP_LINE_RE.fullmatch(line.rstrip("\r\n"))
            if m is None:
                continue
            k, v = m.group(1), m.group(2)
            if k.startswith("persist.") and v:
                migrated[k] = v
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        if proc is not None:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.terminate()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=2.0)
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=1.0)
        for stale in (rootfs / "tmp" / "property_service", rootfs / "tmp" / "__properties__"):
            with contextlib.suppress(OSError):
                stale.unlink()

    if migrated:
        safeio.atomic_write_json(json_path, migrated, mode=0o600, sync=True)
        log(f"migrated {len(migrated)} persist.* properties to {json_path.name}")
        return True
    return False


_DEFAULT_SOCK_MODE = 0o600
_SO_PEERCRED_STRUCT = struct.Struct("3i")


def _get_peer_uid(sock: socket.socket) -> tuple[bool, int | None]:
    """Return ``(supported, uid)`` for an ``AF_UNIX`` peer socket via ``SO_PEERCRED``."""
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None or sock.family != socket.AF_UNIX:
        return False, None
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, _SO_PEERCRED_STRUCT.size)
        _pid, uid, _gid = _SO_PEERCRED_STRUCT.unpack(raw)
        return True, int(uid)
    except (OSError, struct.error):
        return True, None


class MipsPropertyService:
    """Native property server driven by a non-blocking `selectors` + `WakePipe` loop."""

    __slots__ = (
        "rootfs",
        "data_dir",
        "abi",
        "area",
        "sock_file",
        "_sock_mode",
        "_allowed_uids",
        "_lock",
        "_persist_write_lock",
        "_persist_map",
        "_persist_loaded",
        "_persist_rev",
        "_persist_flushed_rev",
        "_persist_dirty",
        "_wake",
        "_srv",
        "_stop_evt",
    )

    def __init__(
        self,
        *,
        rootfs: Path | str,
        data_dir: Path | str,
        abi: PropertyAbiSpec | None = None,
        sock_mode: int = _DEFAULT_SOCK_MODE,
        allowed_uids: frozenset[int] | set[int] | None = None,
    ) -> None:
        self.rootfs = Path(rootfs)
        self.data_dir = Path(data_dir)
        self.abi = abi if abi is not None else PropertyAbiSpec()
        self.area = PropArea(self.rootfs, self.abi)
        sock_file = _confined_rootfs_path(self.rootfs, self.abi.sock_path)
        if sock_file is None:
            raise ValueError(f"unsafe sock_path: {self.abi.sock_path!r}")
        self.sock_file = sock_file
        self._sock_mode = int(sock_mode) & 0o660
        if allowed_uids is None:
            self._allowed_uids: frozenset[int] = frozenset({os.geteuid(), 0})
        else:
            self._allowed_uids = frozenset(int(u) for u in allowed_uids)
        self._lock = threading.Lock()
        self._persist_write_lock = threading.Lock()
        self._persist_map: dict[str, str] = {}
        self._persist_loaded = False
        self._persist_rev = 0
        self._persist_flushed_rev = 0
        self._persist_dirty = False
        self._wake: wake_loop.WakePipe | None = None
        self._srv: socket.socket | None = None
        self._stop_evt: threading.Event | None = None

    @property
    def persist_dirty(self) -> bool:
        with self._lock:
            return self._persist_dirty

    @property
    def persist_rev(self) -> int:
        with self._lock:
            return self._persist_rev

    @property
    def persist_flushed_rev(self) -> int:
        with self._lock:
            return self._persist_flushed_rev

    @property
    def persist_json_path(self) -> Path:
        return self.data_dir / "local" / "miio_prop" / "persist.json"

    def _load_platform_conf(self) -> None:
        p = _confined_rootfs_path(self.rootfs, "/etc/platform.conf")
        if p is None:
            return
        raw = safeio.read_bytes_capped(p, _PLATFORM_CONF_MAX_BYTES, follow_symlinks=True)
        if not raw:
            return
        for line in raw.decode("utf-8", "replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            k, v = stripped.split("=", 1)
            k = k.strip()
            v = v.strip()
            if not k or k.startswith("#"):
                continue
            self.area.set(k, v, allow_ro=True)

    def _load_persist_json(self) -> None:
        obj = safeio.read_json_capped(self.persist_json_path, _PERSIST_JSON_MAX_BYTES, expect_dict=True)
        loaded: dict[str, str] = {}
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(k, str) and isinstance(v, str) and k.startswith("persist.") and v:
                    if self.area.set(k, v, allow_ro=True):
                        loaded[k] = v
        with self._lock:
            self._persist_map = loaded
            self._persist_loaded = True
            self._persist_rev = 0
            self._persist_flushed_rev = 0
            self._persist_dirty = False

    def start(self) -> None:
        """Create/open `/tmp/__properties__`, load initial properties, and bind Unix listener."""
        self.area.open()
        self._load_platform_conf()
        self._load_persist_json()

        self.sock_file.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            self.sock_file.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(self.sock_file))
            os.chmod(self.sock_file, self._sock_mode)
            srv.listen(64)
            srv.setblocking(False)
        except Exception:
            with contextlib.suppress(OSError):
                srv.close()
            self.area.close()
            raise
        self._srv = srv

    def close(self) -> None:
        stop_evt = self._stop_evt
        if stop_evt is not None:
            stop_evt.set()
        wake = self._wake
        if wake is not None:
            wake.poke()
        srv = self._srv
        self._srv = None
        if srv is not None:
            with contextlib.suppress(OSError):
                srv.close()
        with contextlib.suppress(OSError):
            self.sock_file.unlink()
        self.area.close()

    def get_prop(self, name: str) -> str | None:
        return self.area.get(name)

    def list_props(self) -> dict[str, str]:
        return self.area.snapshot()

    def _flush_persist_snapshot_locked(self, rev: int, snapshot: dict[str, str]) -> bool:
        """Write ``snapshot`` at monotonic ``rev`` while holding ``_persist_write_lock``."""
        with self._lock:
            if rev <= self._persist_flushed_rev:
                return True
        try:
            safeio.atomic_write_json(self.persist_json_path, snapshot, mode=0o600, sync=True)
        except OSError as exc:
            with self._lock:
                self._persist_dirty = True
            log(f"persist.json write failed (rev={rev}): {exc}")
            return False
        with self._lock:
            if rev > self._persist_flushed_rev:
                self._persist_flushed_rev = rev
            if self._persist_flushed_rev >= self._persist_rev:
                self._persist_dirty = False
        return True

    def flush_persist(self) -> bool:
        """Retry persisting any dirty ``persist.*`` snapshot."""
        with self._persist_write_lock:
            with self._lock:
                if not self._persist_loaded or not self._persist_dirty:
                    return True
                rev = self._persist_rev
                snapshot = dict(self._persist_map)
            return self._flush_persist_snapshot_locked(rev, snapshot)

    def set_prop(self, name: str, value: str) -> bool:
        """Apply `name=value` to shm and persist `persist.*` entries atomically with revision ordering."""
        if not name.startswith("persist."):
            return self.area.set(name, value, allow_ro=False)
        with self._persist_write_lock:
            ok = self.area.set(name, value, allow_ro=False)
            if not ok:
                return False
            snapshot_to_write: dict[str, str] | None = None
            rev = 0
            with self._lock:
                if not self._persist_loaded:
                    return True
                changed = False
                if value == "":
                    if name in self._persist_map:
                        self._persist_map.pop(name, None)
                        changed = True
                elif self._persist_map.get(name) != value:
                    self._persist_map[name] = value
                    changed = True
                if changed:
                    self._persist_rev += 1
                    self._persist_dirty = True
                    rev = self._persist_rev
                    snapshot_to_write = dict(self._persist_map)
                elif self._persist_dirty:
                    rev = self._persist_rev
                    snapshot_to_write = dict(self._persist_map)
            if snapshot_to_write is not None:
                return self._flush_persist_snapshot_locked(rev, snapshot_to_write)
        return True

    def _handle_packet(self, pkt: bytes) -> None:
        if len(pkt) != self.abi.msg_size:
            return
        cmd = struct.unpack_from("<I", pkt, 0)[0]
        if cmd != self.abi.cmd_setprop:
            return
        n_start = self.abi.msg_name_offset
        n_end = n_start + self.abi.prop_name_max
        v_start = self.abi.msg_value_offset
        v_end = v_start + self.abi.prop_value_max
        raw_name = pkt[n_start:n_end]
        raw_val = pkt[v_start:v_end]
        # Force terminating NUL at buffer bound matching server C string safety
        name_nul = raw_name.find(b"\x00")
        name_b = raw_name if name_nul < 0 else raw_name[:name_nul]
        if len(name_b) >= self.abi.prop_name_max:
            name_b = name_b[:self.abi.prop_name_max - 1]
        val_nul = raw_val.find(b"\x00")
        val_b = raw_val if val_nul < 0 else raw_val[:val_nul]
        if len(val_b) >= self.abi.prop_value_max:
            val_b = val_b[:self.abi.prop_value_max - 1]
        try:
            name = name_b.decode("utf-8", "strict")
            value = val_b.decode("utf-8", "strict")
        except UnicodeDecodeError:
            return
        self.set_prop(name, value)

    def serve_forever(self, stop: threading.Event | None = None) -> int:
        evt = stop if stop is not None else threading.Event()
        self._stop_evt = evt
        if self._srv is None:
            self.start()
        srv = self._srv
        if srv is None:
            return 1

        wake = wake_loop.WakePipe()
        self._wake = wake
        unbind_stop = wake_loop.bind_stop_wake(evt, wake.poke, name="xh-prop-stop")
        sel = selectors.DefaultSelector()
        wr = wake.r
        # fd -> (sock, bytearray, deadline)
        clients: dict[int, tuple[socket.socket, bytearray, float]] = {}

        def _drop_client(fd: int) -> None:
            item = clients.pop(fd, None)
            if item is None:
                return
            csock = item[0]
            with contextlib.suppress(Exception):
                sel.unregister(csock)
            tcp_splice.close_sock(csock)

        try:
            sel.register(srv, selectors.EVENT_READ)
            if wr is not None:
                sel.register(wr, selectors.EVENT_READ)
            msg_size = self.abi.msg_size
            while not evt.is_set():
                now = time.monotonic()
                for fd in [k for k, (_s, _b, dl) in clients.items() if now >= dl]:
                    _drop_client(fd)
                wait_s = 1.0
                if clients:
                    nearest = min(dl for _s, _b, dl in clients.values())
                    wait_s = max(0.02, min(1.0, nearest - now))

                try:
                    events = sel.select(timeout=wait_s)
                except OSError:
                    break

                for key, _mask in events:
                    fobj = key.fileobj
                    if wr is not None and fobj is wr:
                        wake.drain()
                    elif fobj is srv:
                        while True:
                            try:
                                csock, _addr = srv.accept()
                            except BlockingIOError:
                                break
                            except OSError:
                                break
                            if len(clients) >= _MAX_ACTIVE_CLIENTS:
                                tcp_splice.close_sock(csock)
                                continue
                            supported, uid = _get_peer_uid(csock)
                            if supported and (uid is None or uid not in self._allowed_uids):
                                log(f"rejected unauthorized property_service peer uid={uid!r}")
                                tcp_splice.close_sock(csock)
                                continue
                            try:
                                csock.setblocking(False)
                                sel.register(csock, selectors.EVENT_READ)
                                clients[csock.fileno()] = (
                                    csock,
                                    bytearray(),
                                    time.monotonic() + _CLIENT_IDLE_TIMEOUT_S,
                                )
                            except OSError:
                                tcp_splice.close_sock(csock)
                    else:
                        fd = key.fd
                        entry = clients.get(fd)
                        if entry is None:
                            continue
                        csock, buf, _dl = entry
                        rem = msg_size - len(buf)
                        try:
                            chunk = csock.recv(max(1, rem))
                        except BlockingIOError:
                            continue
                        except OSError:
                            _drop_client(fd)
                            continue
                        if not chunk:
                            if len(buf) == msg_size:
                                self._handle_packet(bytes(buf))
                            _drop_client(fd)
                            continue
                        buf.extend(chunk)
                        if len(buf) >= msg_size:
                            self._handle_packet(bytes(buf[:msg_size]))
                            _drop_client(fd)
        finally:
            unbind_stop()
            for fd in list(clients.keys()):
                _drop_client(fd)
            with contextlib.suppress(Exception):
                sel.close()
            self._wake = None
            wake.close()
            self.close()
            flush_all()
        return 0


def _expected_platform_model(rootfs: Path) -> str:
    p = _confined_rootfs_path(rootfs, "/etc/platform.conf")
    if p is not None:
        raw = safeio.read_bytes_capped(p, _PLATFORM_CONF_MAX_BYTES, follow_symlinks=True) or b""
        for ln in raw.decode("utf-8", "replace").splitlines():
            s = ln.strip()
            if s.startswith("ro.sys.model="):
                val = s.split("=", 1)[1].strip()
                if val:
                    return val
    return ""


def _run_mgetprop(rootfs: Path, key: str, chroot_env: dict[str, str]) -> str | None:
    try:
        r = subprocess.run(
            ["chroot", str(rootfs), "/usr/bin/mgetprop", key],
            env=chroot_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.decode("utf-8", "replace").rstrip("\r\n")


def _run_msetprop(rootfs: Path, key: str, value: str, chroot_env: dict[str, str]) -> bool:
    try:
        r = subprocess.run(
            ["chroot", str(rootfs), "/usr/bin/msetprop", key, value],
            env=chroot_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            check=False,
        )
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def verify_live_roundtrip(
    rootfs: Path,
    chroot_env: dict[str, str],
    *,
    expected_model: str = "",
) -> tuple[bool, str]:
    """Verify real `mgetprop`/`msetprop` add, update, delete, and `ro.*` protection against live shm."""
    mget = rootfs / "usr" / "bin" / "mgetprop"
    mset = rootfs / "usr" / "bin" / "msetprop"
    if not mget.is_file() or os.geteuid() != 0:
        return True, "no chroot tools"

    got_model = _run_mgetprop(rootfs, "ro.sys.model", chroot_env)
    if got_model is None or not got_model.strip():
        return False, "mgetprop ro.sys.model empty"
    if expected_model and got_model.strip() != expected_model:
        return False, f"ro.sys.model mismatch: {got_model!r} != {expected_model!r}"

    if not mset.is_file():
        return True, "ok (read-only verify)"

    probe_key = "_xh.abi.probe"
    if not _run_msetprop(rootfs, probe_key, "v1_probe_ok", chroot_env):
        return False, "msetprop add failed"
    if _run_mgetprop(rootfs, probe_key, chroot_env) != "v1_probe_ok":
        return False, "mgetprop add readback mismatch"

    if not _run_msetprop(rootfs, probe_key, "v2_updated_ok", chroot_env):
        return False, "msetprop update failed"
    if _run_mgetprop(rootfs, probe_key, chroot_env) != "v2_updated_ok":
        return False, "mgetprop update readback mismatch"

    if not _run_msetprop(rootfs, probe_key, "", chroot_env):
        return False, "msetprop clear failed"
    if (_run_mgetprop(rootfs, probe_key, chroot_env) or "") != "":
        return False, "mgetprop clear readback non-empty"

    # Read-only properties must stay invariant on write attempts
    _run_msetprop(rootfs, "ro.sys.model", "_xh_denied", chroot_env)
    if _run_mgetprop(rootfs, "ro.sys.model", chroot_env) != got_model:
        return False, "ro.* property was overwritten"

    return True, "ok"


def _abi_cache_path(data_dir: Path) -> Path:
    return data_dir / "local" / "miio_prop" / ".xh_prop_abi.json"


def _save_abi_cache(data_dir: Path, payload: dict[str, object]) -> None:
    with contextlib.suppress(OSError):
        safeio.atomic_write_json(_abi_cache_path(data_dir), payload, mode=0o600, sync=True)


def create_and_verify_native_property_service(
    rootfs: Path,
    data_dir: Path,
    chroot_env: dict[str, str],
    stop_evt: threading.Event,
) -> tuple[MipsPropertyService | None, threading.Thread | None, str]:
    """Probe/load `libmiio_prop` ABI, start native `MipsPropertyService`, and verify roundtrip.

    Returns `(service, thread, reason)`. Returns `(None, None, reason)` on disabled
    config, incompatible ABI, or failed roundtrip so callers fall back to chroot.
    """
    if not safeio.env_flag("XH_NATIVE_PROPERTY_SERVICE", default=True):
        return None, None, "disabled by XH_NATIVE_PROPERTY_SERVICE"

    lib_path = _find_libmiio_prop(rootfs)
    if lib_path is None:
        return None, None, "libmiio_prop.so missing"

    fingerprint = _fingerprint_abi_inputs(rootfs)
    cached = safeio.read_json_capped(_abi_cache_path(data_dir), _ABI_CACHE_MAX_BYTES, expect_dict=True)
    cached_spec: PropertyAbiSpec | None = None
    need_full_probe = True

    if isinstance(cached, dict) and cached.get("fingerprint") == fingerprint:
        if cached.get("compatible") is False:
            return None, None, f"cached incompatible ABI ({cached.get('reason', 'unknown')})"
        raw_abi = cached.get("abi")
        if cached.get("compatible") is True and isinstance(raw_abi, dict):
            cand = PropertyAbiSpec.from_dict(raw_abi)
            ok_v, _ = cand.validate()
            if ok_v:
                cached_spec = cand
                need_full_probe = False

    if cached_spec is None:
        elf_raw = safeio.read_bytes_capped(lib_path, _ELF_MAX_BYTES, follow_symlinks=True)
        if elf_raw is None:
            return None, None, "libmiio_prop.so unreadable"
        elf_info = inspect_libmiio_prop_elf(elf_raw)
        if elf_info is None:
            reason = "ELF missing required __system_property_* symbols"
            _save_abi_cache(data_dir, {"fingerprint": fingerprint, "compatible": False, "reason": reason})
            return None, None, reason

        merged: dict[str, object] = {k: v for k, v in elf_info.items() if k != "symbols_ok"}
        source_parts = ["elf"]
        sock_rel = str(merged.get("sock_path") or _DEFAULT_SOCK_PATH)
        # Wire sniff verifies exact `prop_msg` offsets and works across any ISA (ARM32, Thumb-2, ARM64)
        wire_info = sniff_wire_abi(rootfs, sock_rel, chroot_env)
        if wire_info is not None:
            merged.update(wire_info)
            source_parts.append("wire")
        elif "msg_size" not in merged:
            reason = "unable to determine prop_msg wire size"
            _save_abi_cache(data_dir, {"fingerprint": fingerprint, "compatible": False, "reason": reason})
            return None, None, reason
        merged["source"] = "+".join(source_parts)
        spec = PropertyAbiSpec.from_dict(merged)
        ok_v, v_reason = spec.validate()
        if not ok_v:
            _save_abi_cache(data_dir, {"fingerprint": fingerprint, "compatible": False, "reason": v_reason})
            return None, None, v_reason
    else:
        spec = cached_spec

    migrate_legacy_persist_db(rootfs, data_dir, chroot_env)

    svc = MipsPropertyService(rootfs=rootfs, data_dir=data_dir, abi=spec)
    try:
        svc.start()
    except Exception as exc:
        reason = f"start failed: {type(exc).__name__}"
        with contextlib.suppress(Exception):
            svc.close()
        return None, None, reason

    svc_stop = threading.Event()
    unbind_parent = wake_loop.bind_stop_wake(stop_evt, svc_stop.set, name="xh-prop-parent-stop")

    def _run_svc() -> None:
        try:
            svc.serve_forever(svc_stop)
        finally:
            unbind_parent()

    th = threading.Thread(target=_run_svc, name="xh-mips-prop", daemon=True)
    th.start()

    exp_model = _expected_platform_model(rootfs)
    if need_full_probe:
        ok_rt, rt_reason = verify_live_roundtrip(rootfs, chroot_env, expected_model=exp_model)
    else:
        got = _run_mgetprop(rootfs, "ro.sys.model", chroot_env)
        if got is not None and (not exp_model or got.strip() == exp_model):
            ok_rt, rt_reason = True, "ok (cached ABI)"
        elif (rootfs / "usr" / "bin" / "mgetprop").is_file() and os.geteuid() == 0:
            ok_rt, rt_reason = False, f"cached ABI mgetprop failed ({got!r})"
        else:
            ok_rt, rt_reason = True, "ok (cached ABI, offline)"

    if not ok_rt:
        svc.close()
        th.join(timeout=2.0)
        _save_abi_cache(data_dir, {"fingerprint": fingerprint, "compatible": False, "reason": rt_reason})
        return None, None, rt_reason

    if need_full_probe:
        _save_abi_cache(data_dir, {"fingerprint": fingerprint, "compatible": True, "abi": spec.to_dict()})
    log(
        f"native property service ready ({spec.source}: msg={spec.msg_size} "
        f"name_max={spec.prop_name_max} val_max={spec.prop_value_max} "
        f"pa_size={spec.pa_size} ver={hex(spec.version)})"
    )
    return svc, th, "ok"
