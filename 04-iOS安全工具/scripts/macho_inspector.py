#!/usr/bin/env python3
"""
Cross-Platform Zero-Dependency Mach-O Binary Deep Inspector (v2).

Works on macOS, Linux, and Windows using Python 3 standard library only
(no `otool` or Xcode required). Parses Universal (Fat) and 64-bit Thin Mach-O
executables, dylibs, and frameworks:
  - Header metadata (magic, CPU arch/subtype, filetype, decoded MH_* flags)
  - Segments & Sections (`LC_SEGMENT_64`, VM address, size, rwx permissions)
  - W^X segment anomaly detection (flags any segment with both Write & Execute)
  - Dynamic library dependencies (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`,
    `LC_REEXPORT_DYLIB`, `LC_LOAD_UPWARD_DYLIB`) with version decoding
  - Symbol table & dynamic symbol metadata (`LC_SYMTAB`, `LC_DYSYMTAB`,
    `LC_DYLD_EXPORTS_TRIE`)
  - Build platform & SDK version (`LC_BUILD_VERSION`) & Binary UUID (`LC_UUID`)
  - Encryption info (`LC_ENCRYPTION_INFO_64` / `LC_ENCRYPTION_INFO`)
  - Modern relocation & signature commands (`LC_DYLD_CHAINED_FIXUPS`,
    `LC_CODE_SIGNATURE`, `LC_FUNCTION_STARTS`, `LC_MAIN`)
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional


MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT = 0x01
LC_SYMTAB = 0x02
LC_DYSYMTAB = 0x0B
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_UUID = 0x1B
LC_RPATH = 0x8000001C
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_64 = 0x19
LC_REEXPORT_DYLIB = 0x8000001F
LC_ENCRYPTION_INFO = 0x21
LC_DYLD_INFO_ONLY = 0x80000022
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_FUNCTION_STARTS = 0x26
LC_MAIN = 0x80000028
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034

DYLIB_LOAD_CMDS = {
    LC_LOAD_DYLIB: "LOAD_DYLIB",
    LC_LOAD_WEAK_DYLIB: "WEAK_DYLIB",
    LC_REEXPORT_DYLIB: "REEXPORT_DYLIB",
    LC_LOAD_UPWARD_DYLIB: "UPWARD_DYLIB",
}

CPU_TYPES = {
    7: "x86",
    0x01000007: "x86_64",
    12: "armv7",
    0x0100000C: "arm64",
}

FILE_TYPES = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    6: "MH_DYLIB",
    7: "MH_DYLINKER",
    8: "MH_BUNDLE",
    10: "MH_DSYM",
    11: "MH_KEXT_BUNDLE",
}

HEADER_FLAGS = {
    0x00000001: "MH_NOUNDEFS",
    0x00000004: "MH_DYLDLINK",
    0x00000080: "MH_TWOLEVEL",
    0x00010000: "MH_ALLOW_STACK_EXECUTION",
    0x00200000: "MH_PIE",
    0x01000000: "MH_NO_HEAP_EXECUTION",
    0x02000000: "MH_APP_EXTENSION_SAFE",
}

BUILD_PLATFORMS = {
    1: "macOS",
    2: "iOS",
    3: "tvOS",
    4: "watchOS",
    5: "bridgeOS",
    6: "Mac Catalyst",
    7: "iOS Simulator",
    8: "tvOS Simulator",
    9: "watchOS Simulator",
    11: "visionOS",
    12: "visionOS Simulator",
}


def _decode_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def _decode_version(packed: int) -> str:
    major = (packed >> 16) & 0xFFFF
    minor = (packed >> 8) & 0xFF
    patch = packed & 0xFF
    return f"{major}.{minor}.{patch}"


def _decode_prot(prot: int) -> str:
    return "".join(
        (
            "r" if (prot & 1) else "-",
            "w" if (prot & 2) else "-",
            "x" if (prot & 4) else "-",
        )
    )


def _decode_flags(flags: int) -> List[str]:
    return [name for bit, name in HEADER_FLAGS.items() if flags & bit]


def parse_thin_slice(data: bytes, offset: int = 0) -> Optional[Dict[str, Any]]:
    if len(data) < offset + 28:
        return None

    magic_le = struct.unpack_from("<I", data, offset)[0]
    if magic_le == MH_MAGIC_64:
        endian, is_64, hdr_size = "<", True, 32
    elif magic_le == MH_CIGAM_64:
        endian, is_64, hdr_size = ">", True, 32
    elif magic_le == MH_MAGIC:
        endian, is_64, hdr_size = "<", False, 28
    elif magic_le == MH_CIGAM:
        endian, is_64, hdr_size = ">", False, 28
    else:
        return None

    if len(data) < offset + hdr_size:
        return None

    if is_64:
        _, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from(
            f"{endian}IIIIIIII", data, offset
        )
    else:
        _, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
            f"{endian}IIIIIII", data, offset
        )

    arch = CPU_TYPES.get(cputype, f"0x{cputype:x}")
    if cputype == 0x0100000C and (cpusubtype & 0xFF) == 2:
        arch = "arm64e"

    info: Dict[str, Any] = {
        "arch": arch,
        "is_64bit": is_64,
        "filetype": FILE_TYPES.get(filetype, f"0x{filetype:x}"),
        "flags_raw": f"0x{flags:08x}",
        "flags": _decode_flags(flags),
        "pie": bool(flags & 0x00200000),
        "uuid": None,
        "build_version": None,
        "entry_offset": None,
        "encryption": None,
        "symtab": None,
        "dysymtab": None,
        "has_chained_fixups": False,
        "has_exports_trie": False,
        "has_code_signature": False,
        "has_function_starts": False,
        "wx_anomalies": [],
        "rpaths": [],
        "dylibs": [],
        "segments": [],
    }

    cursor = offset + hdr_size
    cmd_end = min(len(data), cursor + sizeofcmds)
    for _ in range(ncmds):
        if cursor + 8 > cmd_end:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, cursor)
        if cmdsize < 8 or cursor + cmdsize > len(data):
            break

        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _ = (
                struct.unpack_from(f"{endian}16sQQQQIIII", data, cursor + 8)
            )
            seg_name_str = _decode_cstr(segname)
            init_str = _decode_prot(initprot)
            max_str = _decode_prot(maxprot)
            if (initprot & 2) and (initprot & 4):
                info["wx_anomalies"].append(f"{seg_name_str} (initprot={init_str})")
            elif (maxprot & 2) and (maxprot & 4):
                info["wx_anomalies"].append(f"{seg_name_str} (maxprot={max_str})")

            sections: List[Dict[str, Any]] = []
            sec_cursor = cursor + 72
            for _ in range(nsects):
                if sec_cursor + 80 > cursor + cmdsize:
                    break
                sectname, _, s_addr, s_size = struct.unpack_from(
                    f"{endian}16s16sQQ", data, sec_cursor
                )
                sections.append(
                    {
                        "name": _decode_cstr(sectname),
                        "addr": f"0x{s_addr:x}",
                        "size": s_size,
                    }
                )
                sec_cursor += 80
            info["segments"].append(
                {
                    "name": seg_name_str,
                    "vmaddr": f"0x{vmaddr:x}",
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "initprot": init_str,
                    "maxprot": max_str,
                    "sections": sections,
                }
            )
        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from(f"{endian}IIII", data, cursor + 8)
            info["symtab"] = {
                "symoff": symoff,
                "nsyms": nsyms,
                "stroff": stroff,
                "strsize": strsize,
            }
        elif cmd == LC_DYSYMTAB and cmdsize >= 32:
            ilocalsym, nlocalsym, iextdefsym, nextdefsym, iundefsym, nundefsym = struct.unpack_from(
                f"{endian}IIIIII", data, cursor + 8
            )
            info["dysymtab"] = {
                "nlocalsym": nlocalsym,
                "nextdefsym": nextdefsym,
                "nundefsym": nundefsym,
            }
        elif cmd in DYLIB_LOAD_CMDS and cmdsize >= 24:
            str_off, _, cur_ver, compat_ver = struct.unpack_from(
                f"{endian}IIII", data, cursor + 8
            )
            if str_off < cmdsize:
                dylib_path = _decode_cstr(data[cursor + str_off : cursor + cmdsize])
                info["dylibs"].append(
                    {
                        "kind": DYLIB_LOAD_CMDS[cmd],
                        "path": dylib_path,
                        "current_version": _decode_version(cur_ver),
                        "compat_version": _decode_version(compat_ver),
                    }
                )
        elif cmd == LC_RPATH and cmdsize >= 12:
            str_off = struct.unpack_from(f"{endian}I", data, cursor + 8)[0]
            if str_off < cmdsize:
                info["rpaths"].append(_decode_cstr(data[cursor + str_off : cursor + cmdsize]))
        elif cmd == LC_UUID and cmdsize >= 24:
            raw_uuid = data[cursor + 8 : cursor + 24]
            info["uuid"] = str(uuid.UUID(bytes=raw_uuid)).upper()
        elif cmd == LC_BUILD_VERSION and cmdsize >= 24:
            platform, minos, sdk, _ = struct.unpack_from(f"{endian}IIII", data, cursor + 8)
            info["build_version"] = {
                "platform": BUILD_PLATFORMS.get(platform, f"platform_{platform}"),
                "minos": _decode_version(minos),
                "sdk": _decode_version(sdk),
            }
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            cryptoff, cryptsize, cryptid = struct.unpack_from(f"{endian}III", data, cursor + 8)
            info["encryption"] = {
                "cryptoff": cryptoff,
                "cryptsize": cryptsize,
                "cryptid": cryptid,
                "encrypted": cryptid != 0,
            }
        elif cmd == LC_MAIN and cmdsize >= 24:
            entryoff, _ = struct.unpack_from(f"{endian}QQ", data, cursor + 8)
            info["entry_offset"] = f"0x{entryoff:x}"
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            info["has_chained_fixups"] = True
        elif cmd == LC_DYLD_EXPORTS_TRIE:
            info["has_exports_trie"] = True
        elif cmd == LC_CODE_SIGNATURE:
            info["has_code_signature"] = True
        elif cmd == LC_FUNCTION_STARTS:
            info["has_function_starts"] = True

        cursor += cmdsize

    return info


def inspect_macho_bytes(data: bytes, name: str = "<memory>") -> Dict[str, Any]:
    """Inspect thin or universal fat Mach-O bytes."""
    if len(data) < 8:
        raise ValueError("Input too small to be a valid Mach-O binary")

    magic_be = struct.unpack_from(">I", data, 0)[0]
    is_fat = magic_be in (FAT_MAGIC, FAT_MAGIC_64)
    slices: List[Dict[str, Any]] = []

    if is_fat:
        nfat = struct.unpack_from(">I", data, 4)[0]
        is_fat64 = magic_be == FAT_MAGIC_64
        entry_size = 32 if is_fat64 else 20
        cursor = 8
        for _ in range(min(nfat, 16)):
            if cursor + entry_size > len(data):
                break
            if is_fat64:
                _, _, sl_off, sl_size, _, _ = struct.unpack_from(">IIQQII", data, cursor)
            else:
                _, _, sl_off, sl_size, _ = struct.unpack_from(">IIIII", data, cursor)
            cursor += entry_size
            if sl_off + sl_size <= len(data):
                sl = parse_thin_slice(data, sl_off)
                if sl:
                    slices.append(sl)
    else:
        sl = parse_thin_slice(data, 0)
        if sl:
            slices.append(sl)

    if not slices:
        raise ValueError(f"Not a recognized Mach-O binary: {name}")

    return {
        "file": name,
        "size_bytes": len(data),
        "universal_fat": is_fat,
        "slice_count": len(slices),
        "slices": slices,
    }


def format_report(info: Dict[str, Any]) -> str:
    lines = [
        "=" * 72,
        f"Mach-O Inspector: {info['file']} ({info['size_bytes']} bytes, "
        f"{'Universal Fat' if info['universal_fat'] else 'Thin'}, {info['slice_count']} slice(s))",
        "=" * 72,
    ]
    for idx, sl in enumerate(info["slices"], 1):
        lines.append(
            f"\n[Slice #{idx}] Arch: {sl['arch']} | Type: {sl['filetype']} | "
            f"PIE: {'YES' if sl['pie'] else 'NO'} | Flags: {', '.join(sl['flags']) or sl['flags_raw']}"
        )
        if sl["uuid"]:
            lines.append(f"  UUID: {sl['uuid']}")
        if sl["build_version"]:
            bv = sl["build_version"]
            lines.append(f"  Build: {bv['platform']} minOS={bv['minos']} SDK={bv['sdk']}")
        if sl["encryption"] is not None:
            enc = sl["encryption"]
            lines.append(
                f"  FairPlay Encryption: {'ENCRYPTED' if enc['encrypted'] else 'UNENCRYPTED'} "
                f"(cryptid={enc['cryptid']}, offset=0x{enc['cryptoff']:x}, size={enc['cryptsize']})"
            )
        if sl["symtab"]:
            lines.append(
                f"  Symtab: nsyms={sl['symtab']['nsyms']} strsize={sl['symtab']['strsize']}B"
            )
        if sl["dysymtab"]:
            dy = sl["dysymtab"]
            lines.append(
                f"  DySymtab: local={dy['nlocalsym']} extdef={dy['nextdefsym']} undef={dy['nundefsym']}"
            )
        lines.append(
            f"  Features: ChainedFixups={'YES' if sl['has_chained_fixups'] else 'NO'} | "
            f"ExportsTrie={'YES' if sl['has_exports_trie'] else 'NO'} | "
            f"CodeSig={'YES' if sl['has_code_signature'] else 'NO'} | "
            f"FuncStarts={'YES' if sl['has_function_starts'] else 'NO'}"
        )
        if sl["wx_anomalies"]:
            lines.append(f"  [!] W^X Segment Warning: {', '.join(sl['wx_anomalies'])}")
        if sl["segments"]:
            lines.append("  Segments:")
            for seg in sl["segments"]:
                sec_names = ", ".join(s["name"] for s in seg["sections"][:6])
                lines.append(
                    f"    - {seg['name']:14} vm={seg['vmaddr']:14} size={seg['vmsize']:10} "
                    f"prot={seg['initprot']}/{seg['maxprot']} sections=[{sec_names}]"
                )
        if sl["dylibs"]:
            lines.append(f"  Linked Dylibs ({len(sl['dylibs'])}):")
            for d in sl["dylibs"]:
                lines.append(f"    - [{d['kind']}] {d['path']} (ver {d['current_version']})")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-platform zero-dependency Mach-O deep inspector (v2).")
    parser.add_argument("binary", type=Path, help="Path to a Mach-O executable, dylib, or framework binary")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    parser.add_argument("-o", "--output", type=Path, help="Write output to a file")
    args = parser.parse_args(argv)

    try:
        info = inspect_macho_bytes(args.binary.read_bytes(), name=str(args.binary))
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(info, ensure_ascii=False, indent=2) if args.json else format_report(info)
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[+] Mach-O inspection written to: {args.output}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
