"""Offline unit tests for ot/mips_property_service.py and ABI-adaptive integration."""
from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import mips_glue_services as mgs  # noqa: E402
import mips_http_service as mhs  # noqa: E402
import mips_property_service as mps  # noqa: E402


def _encode_arm_imm12(val: int) -> int:
    """Encode an even-rotated 8-bit constant into ARM32 12-bit modified immediate."""
    for rot_half in range(16):
        rot = rot_half * 2
        unrot = ((val << rot) | (val >> (32 - rot))) & 0xFFFFFFFF if rot else val
        if unrot <= 0xFF:
            return (rot_half << 8) | unrot
    raise ValueError(f"cannot encode ARM imm12: {val:#x}")


def _build_synthetic_arm32_elf(
    *,
    magic: int = 0x504F5250,
    version: int = 0xFC6ED0AB,
    header_size: int = 128,
    pa_size: int = 131072,
    prop_name_max: int = 64,
    prop_value_max: int = 512,
    serial_shift: int = 24,
    cmd_setprop: int = 1,
    include_read: bool = True,
    shm_path: bytes = b"/tmp/__properties__",
    sock_path: bytes = b"/tmp/property_service",
) -> bytes:
    """Build a minimal valid little-endian ARM32 ELF with `.dynsym`/`.dynstr`/`.text`/`.rodata`."""
    shstrtab = b"\x00.shstrtab\x00.dynsym\x00.dynstr\x00.text\x00.rodata\x00"
    rodata = shm_path + b"\x00" + sock_path + b"\x00"

    msg_size = 4 + prop_name_max + prop_value_max
    pi_name_off = 4 + prop_value_max

    # Synthetic instruction bodies matching the patterns inspected statically
    init_insns = [
        0xE2412000 | _encode_arm_imm12(header_size),  # sub r2, r1, #header_size
        0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000,
    ]
    init_pool = [magic, version]
    init_blob = struct.pack(f"<{len(init_insns)}I", *init_insns) + struct.pack("<2I", *init_pool)

    area_insns = [
        0xE3A01000 | _encode_arm_imm12(pa_size),  # mov r1, #pa_size
        0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000, 0xE1A00000,
    ]
    area_blob = struct.pack(f"<{len(area_insns)}I", *area_insns)

    read_insns = [
        0xE1A09025 | ((serial_shift & 0x1F) << 7),  # lsr r9, r5, #serial_shift
        0xE2841000 | _encode_arm_imm12(pi_name_off),  # add r1, r4, #pi_name_off
        0xE1A00000, 0xE1A00000,
    ]
    read_blob = struct.pack(f"<{len(read_insns)}I", *read_insns)

    set_insns = [
        0xE3500000 | _encode_arm_imm12(prop_name_max - 1),  # cmp r0, #(name_max - 1)
        0xE3500000 | _encode_arm_imm12(prop_value_max),     # cmp r0, #val_max
        0xE3A07000 | _encode_arm_imm12(cmd_setprop),        # mov r7, #cmd_setprop
        0xE58D7078,                                         # str r7, [sp, #0x78]
        0xE3A02000 | _encode_arm_imm12(msg_size),           # mov r2, #msg_size
        0xE1A00000, 0xE1A00000, 0xE1A00000,
    ]
    set_blob = struct.pack(f"<{len(set_insns)}I", *set_insns)

    text_off_base = 0x1000
    text = bytearray()
    sym_locs: dict[str, tuple[int, int]] = {}
    for sname, sblob in (
        ("__system_properties_init", init_blob),
        ("__system_property_area_init", area_blob),
        ("__system_property_read", read_blob),
        ("__system_property_set", set_blob),
    ):
        if sname == "__system_property_read" and not include_read:
            continue
        start = len(text)
        text.extend(sblob)
        sym_locs[sname] = (text_off_base + start, len(sblob))

    dynstr = bytearray(b"\x00")
    dynsym = bytearray(16)  # STN_UNDEF
    for sname, (sval, ssz) in sym_locs.items():
        nm_off = len(dynstr)
        dynstr.extend(sname.encode("ascii") + b"\x00")
        dynsym.extend(struct.pack("<IIIBBH", nm_off, sval, ssz, 0x12, 0, 3))  # shndx 3 == .text

    # Section layout: null(0), .dynsym(1), .dynstr(2), .text(3), .rodata(4), .shstrtab(5)
    off = 52
    dynsym_off = off
    off += len(dynsym)
    dynstr_off = off
    off += len(dynstr)
    text_off = (off + 3) & ~3
    off = text_off + len(text)
    rodata_off = off
    off += len(rodata)
    shstr_off = off
    off += len(shstrtab)
    shoff = (off + 3) & ~3

    buf = bytearray(shoff + 6 * 40)
    # ELF32 header (ARM e_machine=40)
    struct.pack_into("<16sHHIIIIIHHHHHH", buf, 0,
                     b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
                     3, 40, 1, 0, 0, shoff, 0, 52, 32, 0, 40, 6, 5)
    buf[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    buf[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    buf[text_off:text_off + len(text)] = text
    buf[rodata_off:rodata_off + len(rodata)] = rodata
    buf[shstr_off:shstr_off + len(shstrtab)] = shstrtab

    def put_sh(idx: int, name_str: bytes, stype: int, saddr: int, soff: int, ssz: int, link: int = 0, entsize: int = 0) -> None:
        nm_i = shstrtab.index(name_str) if name_str else 0
        struct.pack_into("<10I", buf, shoff + idx * 40, nm_i, stype, 0, saddr, soff, ssz, link, 0, 4, entsize)

    put_sh(0, b"", 0, 0, 0, 0)
    put_sh(1, b".dynsym\x00", 11, dynsym_off, dynsym_off, len(dynsym), link=2, entsize=16)
    put_sh(2, b".dynstr\x00", 3, dynstr_off, dynstr_off, len(dynstr))
    put_sh(3, b".text\x00", 1, text_off_base, text_off, len(text))
    put_sh(4, b".rodata\x00", 1, rodata_off, rodata_off, len(rodata))
    put_sh(5, b".shstrtab\x00", 3, 0, shstr_off, len(shstrtab))
    return bytes(buf)


def _walk_shm_trie(raw: bytes, abi: mps.PropertyAbiSpec) -> dict[str, tuple[str, int]]:
    """Independent reader verifying exact AOSP/Xiaomi binary trie layout inside `raw`."""
    hdr = struct.unpack_from("<4I", raw, 0)
    assert hdr[2] == abi.magic and hdr[3] == abi.version, hdr
    out: dict[str, tuple[str, int]] = {}

    def walk(rel_off: int) -> None:
        abs_off = abi.header_size + rel_off
        _namelen, prop, left, right, children = struct.unpack_from("<5I", raw, abs_off)
        if prop:
            pabs = abi.header_size + prop
            serial = struct.unpack_from("<I", raw, pabs)[0]
            vlen = (serial >> abi.serial_len_shift) & abi.serial_len_mask
            val = raw[pabs + abi.prop_info_val_offset:pabs + abi.prop_info_val_offset + vlen].decode("utf-8")
            # NUL terminator must match vlen
            assert raw[pabs + abi.prop_info_val_offset + vlen] == 0
            name_raw = raw[pabs + abi.prop_info_name_offset:pabs + abi.prop_info_name_offset + abi.prop_name_max]
            name = name_raw.split(b"\x00", 1)[0].decode("utf-8")
            out[name] = (val, serial)
        if left:
            walk(left)
        if right:
            walk(right)
        if children:
            walk(children)

    walk(0)
    return out


class PropAreaBinaryTests(unittest.TestCase):
    def test_trie_layout_update_clear_and_ro_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            abi = mps.PropertyAbiSpec()
            area = mps.PropArea(rfs, abi)
            area.open()
            try:
                self.assertTrue(area.set("ro.sys.model", "xiaomi.router.rd08", allow_ro=True))
                self.assertFalse(area.set("ro.sys.model", "tampered", allow_ro=False))
                self.assertTrue(area.set("persist.http.access_token", "tok1"))
                self.assertTrue(area.set("persist.http.access_token", "tok_longer_2"))
                self.assertTrue(area.set("persist.temp.clear", "abc"))
                self.assertTrue(area.set("persist.temp.clear", ""))
                # Reject invalid names / oversize values
                self.assertFalse(area.set("", "x"))
                self.assertFalse(area.set("a..b", "x"))
                self.assertFalse(area.set(".lead", "x"))
                self.assertFalse(area.set("k" * 64, "x"))
                self.assertFalse(area.set("ok.long", "v" * 512))
                self.assertEqual(area.get("ro.sys.model"), "xiaomi.router.rd08")
                self.assertEqual(area.get("persist.http.access_token"), "tok_longer_2")
            finally:
                area.close()

            raw = (rfs / "tmp" / "__properties__").read_bytes()
            self.assertEqual(len(raw), abi.pa_size)
            parsed = _walk_shm_trie(raw, abi)
            self.assertEqual(parsed["ro.sys.model"][0], "xiaomi.router.rd08")
            self.assertEqual(parsed["persist.http.access_token"][0], "tok_longer_2")
            ser_tok = parsed["persist.http.access_token"][1]
            # dirty bit (bit 0) cleared; upper byte carries length 12; update version == 2
            self.assertEqual(ser_tok & 1, 0)
            self.assertEqual(ser_tok >> 24, len("tok_longer_2"))
            self.assertEqual(ser_tok & 0xFFFFFF, 2)
            self.assertEqual(parsed["persist.temp.clear"][0], "")
            self.assertEqual(parsed["persist.temp.clear"][1] >> 24, 0)

    def test_mutated_abi_spec_adapts_trie_and_wire_sizes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            abi = mps.PropertyAbiSpec(
                magic=0x504F5250,
                version=0x11223344,
                pa_size=65536,
                prop_name_max=96,
                prop_value_max=256,
                prop_info_name_offset=4 + 256,
                serial_len_shift=22,
                cmd_setprop=2,
                msg_value_offset=4 + 96,
                msg_size=4 + 96 + 256,
                shm_path="/tmp/__properties__custom",
                sock_path="/tmp/property_service_custom",
            )
            svc = mps.MipsPropertyService(rootfs=rfs, data_dir=data, abi=abi)
            svc.start()
            stop = threading.Event()
            th = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
            th.start()
            try:
                long_name = "custom." + ("x" * 70)
                long_val = "v" * 200
                pkt = bytearray(abi.msg_size)
                struct.pack_into("<I", pkt, 0, 2)
                pkt[abi.msg_name_offset:abi.msg_name_offset + len(long_name)] = long_name.encode()
                pkt[abi.msg_value_offset:abi.msg_value_offset + len(long_val)] = long_val.encode()

                cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                cli.connect(str(svc.sock_file))
                # Send split chunks matching partial stream delivery
                cli.sendall(pkt[:100])
                time.sleep(0.01)
                cli.sendall(pkt[100:])
                # Wait for server close confirming completion (mirrors libmiio_prop poll)
                self.assertEqual(cli.recv(16), b"")
                cli.close()
                self.assertEqual(svc.get_prop(long_name), long_val)
            finally:
                stop.set()
                svc.close()
                th.join(timeout=2.0)

            raw = (rfs / "tmp" / "__properties__custom").read_bytes()
            parsed = _walk_shm_trie(raw, abi)
            self.assertEqual(parsed[long_name][0], long_val)


class ElfAndWireProbeTests(unittest.TestCase):
    def test_inspect_libmiio_prop_elf_default_and_mutated_and_incompatible(self) -> None:
        default_elf = _build_synthetic_arm32_elf()
        info = mps.inspect_libmiio_prop_elf(default_elf)
        assert info is not None
        self.assertEqual(info["magic"], 0x504F5250)
        self.assertEqual(info["version"], 0xFC6ED0AB)
        self.assertEqual(info["header_size"], 128)
        self.assertEqual(info["pa_size"], 131072)
        self.assertEqual(info["prop_name_max"], 64)
        self.assertEqual(info["prop_value_max"], 512)
        self.assertEqual(info["prop_info_name_offset"], 516)
        self.assertEqual(info["serial_len_shift"], 24)
        self.assertEqual(info["cmd_setprop"], 1)
        self.assertEqual(info["msg_size"], 580)

        mutated_elf = _build_synthetic_arm32_elf(
            version=0xAABBCCDD,
            pa_size=262144,
            prop_name_max=96,
            prop_value_max=256,
            serial_shift=22,
            cmd_setprop=3,
        )
        m_info = mps.inspect_libmiio_prop_elf(mutated_elf)
        assert m_info is not None
        self.assertEqual(m_info["version"], 0xAABBCCDD)
        self.assertEqual(m_info["pa_size"], 262144)
        self.assertEqual(m_info["prop_name_max"], 96)
        self.assertEqual(m_info["prop_value_max"], 256)
        self.assertEqual(m_info["prop_info_name_offset"], 260)
        self.assertEqual(m_info["serial_len_shift"], 22)
        self.assertEqual(m_info["cmd_setprop"], 3)
        self.assertEqual(m_info["msg_size"], 356)

        bad_elf = _build_synthetic_arm32_elf(include_read=False)
        self.assertIsNone(mps.inspect_libmiio_prop_elf(bad_elf))
        self.assertIsNone(mps.inspect_libmiio_prop_elf(b"not an elf"))

    def test_parse_wire_sniff_packet_custom_layout(self) -> None:
        pkt = bytearray(356)
        struct.pack_into("<I", pkt, 0, 2)
        pkt[4:4 + 13] = b"_xh.abi.probe"
        pkt[100:100 + 17] = b"xh_abi_val_7f3a9c"
        parsed = mps.parse_wire_sniff_packet(bytes(pkt))
        assert parsed is not None
        self.assertEqual(parsed["cmd_setprop"], 2)
        self.assertEqual(parsed["msg_name_offset"], 4)
        self.assertEqual(parsed["prop_name_max"], 96)
        self.assertEqual(parsed["msg_value_offset"], 100)
        self.assertEqual(parsed["prop_value_max"], 256)
        self.assertEqual(parsed["msg_size"], 356)
        self.assertEqual(parsed["prop_info_name_offset"], 260)


class ServicePersistenceAndFallbackTests(unittest.TestCase):
    def test_platform_conf_and_persist_json_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            (rfs / "etc").mkdir(parents=True)
            (rfs / "etc" / "platform.conf").write_text(
                "# header comment\nro.sys.model=xiaomi.router.rd08\nro.sys.priority = 160.0.0\n",
                encoding="utf-8",
            )
            svc = mps.MipsPropertyService(rootfs=rfs, data_dir=data)
            svc.start()
            try:
                self.assertEqual(svc.get_prop("ro.sys.model"), "xiaomi.router.rd08")
                self.assertEqual(svc.get_prop("ro.sys.priority"), "160.0.0")
                self.assertFalse(svc.set_prop("ro.sys.model", "bad"))
                self.assertTrue(svc.set_prop("persist.ot.did", "123456789"))
                self.assertTrue(svc.set_prop("persist.temp.drop", "tmp"))
                self.assertTrue(svc.set_prop("persist.temp.drop", ""))
                self.assertTrue(svc.persist_json_path.is_file())
                mode = svc.persist_json_path.stat().st_mode & 0o777
                self.assertEqual(mode, 0o600)
                saved = json.loads(svc.persist_json_path.read_text(encoding="utf-8"))
                self.assertEqual(saved, {"persist.ot.did": "123456789"})
            finally:
                svc.close()

            # Restart reloads persist.json
            svc2 = mps.MipsPropertyService(rootfs=rfs, data_dir=data)
            svc2.start()
            try:
                self.assertEqual(svc2.get_prop("persist.ot.did"), "123456789")
            finally:
                svc2.close()

    def test_create_and_verify_caches_incompatible_abi_and_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            (rfs / "usr" / "lib").mkdir(parents=True)
            (rfs / "etc").mkdir(parents=True)
            (rfs / "etc" / "platform.conf").write_text("ro.sys.model=xiaomi.router.rd08\n", encoding="utf-8")
            (rfs / "usr" / "lib" / "libmiio_prop.so").write_bytes(_build_synthetic_arm32_elf(include_read=False))

            stop = threading.Event()
            svc, th, reason = mps.create_and_verify_native_property_service(rfs, data, {}, stop)
            self.assertIsNone(svc)
            self.assertIsNone(th)
            self.assertIn("symbol", reason.lower())
            cache = json.loads((data / "local" / "miio_prop" / ".xh_prop_abi.json").read_text(encoding="utf-8"))
            self.assertIs(cache["compatible"], False)

            # Second call reads cached incompatibility directly
            svc2, th2, reason2 = mps.create_and_verify_native_property_service(rfs, data, {}, stop)
            self.assertIsNone(svc2)
            self.assertIsNone(th2)
            self.assertIn("cached incompatible", reason2)

    def test_create_and_verify_adapts_and_stops_cleanly_on_parent_evt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            (rfs / "usr" / "lib").mkdir(parents=True)
            (rfs / "etc").mkdir(parents=True)
            (rfs / "etc" / "platform.conf").write_text("ro.sys.model=xiaomi.router.rd08\n", encoding="utf-8")
            (rfs / "usr" / "lib" / "libmiio_prop.so").write_bytes(_build_synthetic_arm32_elf())

            stop = threading.Event()
            svc, th, reason = mps.create_and_verify_native_property_service(rfs, data, {}, stop)
            self.assertIsNotNone(svc, reason)
            self.assertIsNotNone(th)
            assert svc is not None and th is not None
            try:
                self.assertEqual(svc.get_prop("ro.sys.model"), "xiaomi.router.rd08")
                cache = json.loads((data / "local" / "miio_prop" / ".xh_prop_abi.json").read_text(encoding="utf-8"))
                self.assertIs(cache["compatible"], True)
            finally:
                stop.set()
                svc.close()
                th.join(timeout=2.0)
            self.assertFalse(th.is_alive())

    def test_glue_and_http_use_prop_svc_without_chroot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            (rfs / "etc").mkdir(parents=True)
            (rfs / "etc" / "platform.conf").write_text("ro.sys.model=xiaomi.router.rd08\n", encoding="utf-8")
            svc = mps.MipsPropertyService(rootfs=rfs, data_dir=data)
            svc.start()
            try:
                svc.set_prop("persist.ot.did", "987654321")
                svc.set_prop("persist.ot.miio_uid", "112233")
                svc.set_prop("persist.ot.homeid", "445566")
                svc.set_prop("persist.http.access_token", "native-tok")
                svc.set_prop("persist.http.expire_time", str(int(time.time()) + 3600))

                with mock.patch.object(mgs.subprocess, "run", side_effect=AssertionError("unexpected chroot")):
                    glue = mgs.MipsGlueService(rootfs=rfs, data_dir=data, prop_svc=svc)
                    st = glue._basegw._status_dict_locked()
                    self.assertTrue(st["bindStatus"])
                    self.assertEqual(st["homeid"], "445566")
                    glue._basegw._write_props_batched({"homeName": "TestHome"})
                    self.assertEqual(svc.get_prop("persist.basegw.homeinfo.name"), "TestHome")
                    glue._othook.shutdown()

                with mock.patch.object(mhs.subprocess, "run", side_effect=AssertionError("unexpected chroot")):
                    http = mhs.MipsHttpService(rootfs=rfs, data_dir=data, prop_svc=svc)
                    try:
                        self.assertEqual(http._access_token, "native-tok")
                    finally:
                        http.close()
            finally:
                svc.close()

    def test_sock_mode_peercred_and_persist_write_failure_revisioning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            (rfs / "etc").mkdir(parents=True)
            (rfs / "etc" / "platform.conf").write_text("ro.sys.model=xiaomi.router.rd08\n", encoding="utf-8")
            svc = mps.MipsPropertyService(rootfs=rfs, data_dir=data, allowed_uids=frozenset({99999}))
            svc.start()
            stop = threading.Event()
            th = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
            th.start()
            try:
                self.assertEqual(svc.sock_file.stat().st_mode & 0o777, 0o600)
                with mock.patch.object(mps, "_get_peer_uid", return_value=(True, 12345)):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                        cli.settimeout(1.0)
                        cli.connect(str(svc.sock_file))
                        pkt = bytearray(svc.abi.msg_size)
                        struct.pack_into("<I", pkt, 0, svc.abi.cmd_setprop)
                        pkt[svc.abi.msg_name_offset : svc.abi.msg_name_offset + 12] = b"persist.evil"
                        pkt[svc.abi.msg_value_offset : svc.abi.msg_value_offset + 3] = b"yes"
                        cli.sendall(pkt)
                        self.assertEqual(cli.recv(16), b"")
                time.sleep(0.05)
                self.assertIsNone(svc.get_prop("persist.evil"))
            finally:
                stop.set()
                svc.close()
                th.join(timeout=2.0)

        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            (rfs / "etc").mkdir(parents=True)
            (rfs / "etc" / "platform.conf").write_text("ro.sys.model=xiaomi.router.rd08\n", encoding="utf-8")
            svc = mps.MipsPropertyService(rootfs=rfs, data_dir=data)
            svc.start()
            try:
                self.assertTrue(svc.set_prop("persist.a", "1"))
                self.assertFalse(svc.persist_dirty)
                rev1 = svc.persist_flushed_rev

                # Disk failure must return False, keep dirty flag, and not advance flushed rev
                with mock.patch.object(mps.safeio, "atomic_write_json", side_effect=OSError("disk full")):
                    self.assertFalse(svc.set_prop("persist.a", "2"))
                self.assertTrue(svc.persist_dirty)
                self.assertEqual(svc.persist_flushed_rev, rev1)
                self.assertGreater(svc.persist_rev, rev1)

                # Retry flush persists latest snapshot cleanly
                self.assertTrue(svc.flush_persist())
                self.assertFalse(svc.persist_dirty)
                self.assertEqual(svc.persist_flushed_rev, svc.persist_rev)
                saved = json.loads(svc.persist_json_path.read_text(encoding="utf-8"))
                self.assertEqual(saved, {"persist.a": "2"})

                # Concurrent writes are serialized so last-written file matches latest revision
                def writer(start: int) -> None:
                    for i in range(start, start + 15):
                        svc.set_prop("persist.seq", str(i))

                t1 = threading.Thread(target=writer, args=(0,))
                t2 = threading.Thread(target=writer, args=(100,))
                t1.start()
                t2.start()
                t1.join(5.0)
                t2.join(5.0)
                self.assertFalse(svc.persist_dirty)
                disk = json.loads(svc.persist_json_path.read_text(encoding="utf-8"))
                self.assertEqual(disk["persist.seq"], svc.get_prop("persist.seq"))
            finally:
                svc.close()


if __name__ == "__main__":
    unittest.main()
