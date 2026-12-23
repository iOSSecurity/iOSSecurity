#!/usr/bin/env python3
"""Unit tests for macho_inspector.py (v2) using synthetic Mach-O binaries."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
import uuid
from pathlib import Path

import macho_inspector as mi


def _pad8(data: bytes) -> bytes:
    rem = len(data) % 8
    return data if rem == 0 else data + b"\x00" * (8 - rem)


def build_rich_macho64(*, rwx_segment: bool = False) -> bytes:
    initprot = 7 if rwx_segment else 5  # rwx vs r-x
    maxprot = 7 if rwx_segment else 5
    sect = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text",
        b"__TEXT",
        0x100004000,
        0x200,
        0x4000,
        2,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    seg_body = (
        struct.pack("<16sQQQQIIII", b"__TEXT", 0x100000000, 0x8000, 0, 0x8000, maxprot, initprot, 1, 0)
        + sect
    )
    lc_seg = struct.pack("<II", mi.LC_SEGMENT_64, 8 + len(seg_body)) + seg_body

    dylib_str = _pad8(b"/System/Library/Frameworks/Security.framework/Security\x00")
    dylib_cmdsize = 24 + len(dylib_str)
    lc_dylib = (
        struct.pack("<IIIIII", mi.LC_LOAD_DYLIB, dylib_cmdsize, 24, 2, (1 << 16) | (2 << 8) | 3, (1 << 16))
        + dylib_str
    )

    sample_uuid = uuid.UUID("12345678-1234-5678-1234-567812345678")
    lc_uuid = struct.pack("<II", mi.LC_UUID, 24) + sample_uuid.bytes
    lc_build = struct.pack("<IIIIII", mi.LC_BUILD_VERSION, 24, 2, (16 << 16), (18 << 16) | (2 << 8), 0)
    lc_enc = struct.pack("<IIIIII", mi.LC_ENCRYPTION_INFO_64, 24, 0x4000, 0x1000, 0, 0)
    lc_symtab = struct.pack("<IIIIII", mi.LC_SYMTAB, 24, 0x5000, 128, 0x5800, 2048)
    lc_dysymtab = struct.pack("<IIIIIIII", mi.LC_DYSYMTAB, 32, 0, 10, 10, 40, 50, 78)
    lc_fixups = struct.pack("<IIII", mi.LC_DYLD_CHAINED_FIXUPS, 16, 0x6000, 0x100)
    lc_exports = struct.pack("<IIII", mi.LC_DYLD_EXPORTS_TRIE, 16, 0x6100, 0x80)
    lc_sig = struct.pack("<IIII", mi.LC_CODE_SIGNATURE, 16, 0x7000, 0x400)
    lc_rpath_str = _pad8(b"@executable_path/Frameworks\x00")
    lc_rpath = struct.pack("<III", mi.LC_RPATH, 12 + len(lc_rpath_str), 12) + lc_rpath_str

    cmds = (
        lc_seg
        + lc_dylib
        + lc_uuid
        + lc_build
        + lc_enc
        + lc_symtab
        + lc_dysymtab
        + lc_fixups
        + lc_exports
        + lc_sig
        + lc_rpath
    )
    flags = 0x00200000 | 0x00000004 | 0x00000080
    hdr = struct.pack("<IIIIIIII", mi.MH_MAGIC_64, 0x0100000C, 2, 2, 11, len(cmds), flags, 0)
    return hdr + cmds


class TestMachOInspector(unittest.TestCase):
    def test_rich_thin_macho_parsing_v2(self) -> None:
        raw = build_rich_macho64(rwx_segment=False)
        info = mi.inspect_macho_bytes(raw, name="TestBin")
        self.assertFalse(info["universal_fat"])
        self.assertEqual(info["slice_count"], 1)

        sl = info["slices"][0]
        self.assertEqual(sl["arch"], "arm64e")
        self.assertEqual(sl["filetype"], "MH_EXECUTE")
        self.assertTrue(sl["pie"])
        self.assertEqual(sl["uuid"], "12345678-1234-5678-1234-567812345678")
        self.assertEqual(sl["build_version"]["minos"], "16.0.0")
        self.assertEqual(sl["symtab"]["nsyms"], 128)
        self.assertEqual(sl["dysymtab"]["nundefsym"], 78)
        self.assertTrue(sl["has_chained_fixups"])
        self.assertTrue(sl["has_exports_trie"])
        self.assertTrue(sl["has_code_signature"])
        self.assertEqual(sl["rpaths"], ["@executable_path/Frameworks"])
        self.assertEqual(sl["wx_anomalies"], [])

    def test_wx_segment_anomaly_detection(self) -> None:
        raw = build_rich_macho64(rwx_segment=True)
        info = mi.inspect_macho_bytes(raw, name="RwxBin")
        sl = info["slices"][0]
        self.assertEqual(len(sl["wx_anomalies"]), 1)
        self.assertIn("rwx", sl["wx_anomalies"][0])
        self.assertIn("W^X Segment Warning", mi.format_report(info))

    def test_universal_fat_binary_inspection(self) -> None:
        s1 = build_rich_macho64()
        s2 = build_rich_macho64()
        off1 = 8 + 40
        off2 = off1 + len(s1)
        fat = (
            struct.pack(">II", mi.FAT_MAGIC, 2)
            + struct.pack(">IIIII", 0x0100000C, 2, off1, len(s1), 14)
            + struct.pack(">IIIII", 0x0100000C, 2, off2, len(s2), 14)
            + s1
            + s2
        )
        info = mi.inspect_macho_bytes(fat, name="FatBin")
        self.assertTrue(info["universal_fat"])
        self.assertEqual(info["slice_count"], 2)

    def test_cli_json_output_and_text_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "AppBin"
            out_path = Path(tmp) / "out.json"
            bin_path.write_bytes(build_rich_macho64())

            rc = mi.main([str(bin_path), "--json", "-o", str(out_path)])
            self.assertEqual(rc, 0)
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["slices"][0]["arch"], "arm64e")

            text = mi.format_report(parsed)
            self.assertIn("Security.framework", text)
            self.assertIn("ExportsTrie=YES", text)

    def test_invalid_binary_and_cli_error(self) -> None:
        with self.assertRaises(ValueError):
            mi.inspect_macho_bytes(b"NOT_A_MACHO_FILE_12345678", name="bad")
        with self.assertRaises(ValueError):
            mi.inspect_macho_bytes(b"TINY", name="tiny")
        self.assertEqual(mi.main(["/nonexistent/MachO"]), 1)

    def test_32bit_armv7_thin_slice_parsing(self) -> None:
        lc_enc = struct.pack("<IIIII", mi.LC_ENCRYPTION_INFO, 20, 0x1000, 0x2000, 1)
        hdr = struct.pack("<IIIIIII", mi.MH_MAGIC, 12, 9, 2, 1, len(lc_enc), 0x00200000)
        info = mi.inspect_macho_bytes(hdr + lc_enc, name="Legacy32")
        sl = info["slices"][0]
        self.assertFalse(sl["is_64bit"])
        self.assertEqual(sl["arch"], "armv7")
        self.assertTrue(sl["encryption"]["encrypted"])

    def test_lc_main_and_weak_dylib_parsing(self) -> None:
        weak_str = _pad8(b"/usr/lib/libSwiftDemo.dylib\x00")
        lc_weak = struct.pack("<IIIIII", mi.LC_LOAD_WEAK_DYLIB, 24 + len(weak_str), 24, 2, (2 << 16), (1 << 16)) + weak_str
        lc_main = struct.pack("<IIQQ", mi.LC_MAIN, 24, 0x4560, 0)
        cmds = lc_weak + lc_main
        hdr = struct.pack("<IIIIIIII", mi.MH_MAGIC_64, 0x0100000C, 0, 2, 2, len(cmds), 0x00200000, 0)
        info = mi.inspect_macho_bytes(hdr + cmds, name="MainBin")
        sl = info["slices"][0]
        self.assertEqual(sl["arch"], "arm64")
        self.assertEqual(sl["entry_offset"], "0x4560")
        self.assertEqual(sl["dylibs"][0]["kind"], "WEAK_DYLIB")


if __name__ == "__main__":
    unittest.main()
