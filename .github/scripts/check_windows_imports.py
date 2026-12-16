#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Inspect a Windows PE32+ executable's Import Table to enforce static CRT and OS-DLL allowlist."""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

FORBIDDEN_PREFIXES = (
    "vcruntime",
    "msvcp",
    "msvcr",
    "concrt",
    "ucrtbase",
    "api-ms-win-crt-",
)

ALLOWED_EXACT = frozenset(
    {
        "advapi32.dll",
        "bcrypt.dll",
        "bcryptprimitives.dll",
        "dnsapi.dll",
        "kernel32.dll",
        "ntdll.dll",
        "secur32.dll",
        "user32.dll",  # SendMessageTimeoutW (WM_SETTINGCHANGE broadcast for HKCU\Environment)
        "userenv.dll",
        "winhttp.dll",
        "ws2_32.dll",
    }
)

ALLOWED_PREFIXES = ("api-ms-win-core-",)


def rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int:
    for virtual_addr, virtual_size, raw_size, raw_ptr in sections:
        span = max(virtual_size, raw_size)
        if virtual_addr <= rva < virtual_addr + span:
            return raw_ptr + (rva - virtual_addr)
    raise ValueError(f"RVA 0x{rva:x} does not fall within any PE section")


def read_c_string(data: bytes, offset: int) -> str:
    end = data.find(b"\x00", offset)
    if end == -1:
        raise ValueError(f"Unterminated C string at file offset 0x{offset:x}")
    return data[offset:end].decode("ascii")


def parse_pe32plus_imports(data: bytes) -> list[str]:
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("Not a valid PE file (missing MZ header)")
    (pe_offset,) = struct.unpack_from("<I", data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("Not a valid PE file (missing PE signature)")

    _machine, num_sections, _ts, _sym, _nsym, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, pe_offset + 4
    )
    opt_offset = pe_offset + 24
    if opt_offset + opt_size > len(data):
        raise ValueError("Truncated PE optional header")

    (magic,) = struct.unpack_from("<H", data, opt_offset)
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ (0x20b), got 0x{magic:x}")

    # PE32+ DataDirectory starts at optional header offset 112; entry 1 is Import Table (offset 120).
    if opt_size < 128:
        raise ValueError("PE32+ optional header too small for Import Table directory")
    import_rva, import_size = struct.unpack_from("<II", data, opt_offset + 120)

    sections_offset = opt_offset + opt_size
    sections: list[tuple[int, int, int, int]] = []
    for i in range(num_sections):
        sec_off = sections_offset + i * 40
        if sec_off + 40 > len(data):
            raise ValueError("Truncated PE section table")
        virtual_size, virtual_addr, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, sec_off + 8
        )
        sections.append((virtual_addr, virtual_size, raw_size, raw_ptr))

    if import_rva == 0 or import_size == 0:
        return []

    desc_offset = rva_to_offset(import_rva, sections)
    dlls: list[str] = []
    while True:
        if desc_offset + 20 > len(data):
            raise ValueError("Truncated PE import descriptor")
        orig_first_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", data, desc_offset
        )
        if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_offset = rva_to_offset(name_rva, sections)
        dlls.append(read_c_string(data, name_offset))
        desc_offset += 20

    return sorted(dlls, key=str.lower)


def validate_dlls(dlls: list[str]) -> list[str]:
    errors: list[str] = []
    if not dlls:
        errors.append("PE import table is unexpectedly empty")
        return errors
    for dll in dlls:
        low = dll.lower()
        if any(low.startswith(prefix) for prefix in FORBIDDEN_PREFIXES):
            errors.append(f"Forbidden dynamic CRT dependency: {dll}")
        elif low not in ALLOWED_EXACT and not any(low.startswith(p) for p in ALLOWED_PREFIXES):
            errors.append(f"Unexpected non-allowlisted DLL import: {dll}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Path to built pacgate.exe")
    args = parser.parse_args(argv)

    data = args.binary.read_bytes()
    dlls = parse_pe32plus_imports(data)
    print(f"Imported DLLs ({len(dlls)}): {', '.join(dlls)}")
    errors = validate_dlls(dlls)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("OK: static CRT verified and all imported DLLs are allowlisted Windows OS DLLs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
