#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build deterministic Windows ZIP bundles and unified release SHA256SUMS.txt."""

from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

# Fixed ZIP timestamp (UTC) for bit-for-bit reproducible archive hashes.
FIXED_ZIP_DATE_TIME = (2026, 1, 1, 0, 0, 0)
TEXT_CRLF_ARCHIVE_NAMES = frozenset({"install.cmd", "uninstall.cmd", "README.txt"})


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_crlf(data: bytes) -> bytes:
    """Normalize LF/CRLF text to CRLF for reliable Windows cmd.exe execution."""
    text = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    return text.replace("\n", "\r\n").encode("utf-8")


def format_sha256sums(entries: list[tuple[str, bytes]]) -> bytes:
    """Format standard GNU coreutils two-space SHA256SUMS lines sorted by filename."""
    lines = [
        f"{sha256_bytes(content)}  {name}\n"
        for name, content in sorted(entries, key=lambda item: item[0])
    ]
    return "".join(lines).encode("utf-8")


def build_windows_zip(
    *,
    exe_path: Path,
    sbom_path: Path,
    license_path: Path,
    notice_path: Path,
    packaging_dir: Path,
    zip_out: Path,
) -> Path:
    """Build a deterministic self-contained Windows .zip bundle with internal SHA256SUMS.txt."""
    source_files: dict[str, Path] = {
        "LICENSE": license_path,
        "NOTICE": notice_path,
        "README.txt": packaging_dir / "README.txt",
        "install.cmd": packaging_dir / "install.cmd",
        "pacgate.cdx.json": sbom_path,
        "pacgate.exe": exe_path,
        "uninstall.cmd": packaging_dir / "uninstall.cmd",
    }

    payloads: list[tuple[str, bytes]] = []
    for archive_name in sorted(source_files):
        src = source_files[archive_name]
        if not src.is_file():
            raise FileNotFoundError(f"missing required bundle input: {src}")
        raw = src.read_bytes()
        if archive_name in TEXT_CRLF_ARCHIVE_NAMES:
            raw = normalize_crlf(raw)
        payloads.append((archive_name, raw))

    sums_bytes = format_sha256sums(payloads)
    all_entries = sorted([*payloads, ("SHA256SUMS.txt", sums_bytes)], key=lambda item: item[0])

    zip_out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        zip_out,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=9,
    ) as zf:
        for archive_name, content in all_entries:
            info = zipfile.ZipInfo(filename=archive_name, date_time=FIXED_ZIP_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 0  # MS-DOS / Windows
            info.external_attr = 0o644 << 16
            zf.writestr(info, content)

    return zip_out


def verify_zip_hashes(zip_path: Path) -> list[str]:
    """Verify every entry inside a pacgate Windows ZIP matches its internal SHA256SUMS.txt."""
    errors: list[str] = []
    with zipfile.ZipFile(zip_path, mode="r") as zf:
        names = set(zf.namelist())
        if "SHA256SUMS.txt" not in names:
            return ["missing SHA256SUMS.txt in archive"]
        sums_text = zf.read("SHA256SUMS.txt").decode("utf-8")
        expected: dict[str, str] = {}
        for line_no, line in enumerate(sums_text.splitlines(), start=1):
            if not line.strip():
                continue
            parts = line.split("  ", 1)
            if len(parts) != 2 or len(parts[0]) != 64:
                errors.append(f"malformed SHA256SUMS.txt line {line_no}: {line!r}")
                continue
            expected[parts[1]] = parts[0].lower()

        data_names = names - {"SHA256SUMS.txt"}
        if set(expected.keys()) != data_names:
            missing = sorted(data_names - set(expected.keys()))
            extra = sorted(set(expected.keys()) - data_names)
            if missing:
                errors.append(f"archive entries missing from SHA256SUMS.txt: {missing}")
            if extra:
                errors.append(f"SHA256SUMS.txt entries missing from archive: {extra}")

        for name, exp_digest in sorted(expected.items()):
            if name not in names:
                continue
            actual = sha256_bytes(zf.read(name))
            if actual != exp_digest:
                errors.append(f"hash mismatch for {name}: expected {exp_digest}, got {actual}")
    return errors


def write_unified_sha256sums(files: list[Path], out_path: Path) -> Path:
    """Write a sorted, LF-terminated SHA256SUMS.txt covering all release artifacts."""
    seen: dict[str, Path] = {}
    for file_path in files:
        if not file_path.is_file():
            raise FileNotFoundError(f"cannot hash missing file: {file_path}")
        if file_path.name in seen:
            raise ValueError(f"duplicate artifact basename in SHA256SUMS: {file_path.name}")
        seen[file_path.name] = file_path
    entries = [(name, path.read_bytes()) for name, path in seen.items()]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(format_sha256sums(entries))
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, help="Path to compiled pacgate.exe")
    parser.add_argument("--sbom", type=Path, help="Path to CycloneDX pacgate.cdx.json")
    parser.add_argument("--license", type=Path, default=Path("LICENSE"))
    parser.add_argument("--notice", type=Path, default=Path("NOTICE"))
    parser.add_argument("--packaging-dir", type=Path, default=Path("packaging/windows"))
    parser.add_argument("--zip-out", type=Path, help="Destination path for Windows .zip bundle")
    parser.add_argument(
        "--verify-zip",
        type=Path,
        help="Verify internal SHA256SUMS.txt of an existing Windows .zip bundle",
    )
    parser.add_argument(
        "--sha256sums-out",
        type=Path,
        help="Optional unified SHA256SUMS.txt covering all --hash-file inputs",
    )
    parser.add_argument(
        "--hash-file",
        type=Path,
        action="append",
        default=[],
        help="Artifact file to include in --sha256sums-out (repeatable)",
    )
    args = parser.parse_args(argv)

    did_work = False
    if args.zip_out is not None:
        if args.exe is None or args.sbom is None:
            parser.error("--zip-out requires --exe and --sbom")
        build_windows_zip(
            exe_path=args.exe,
            sbom_path=args.sbom,
            license_path=args.license,
            notice_path=args.notice,
            packaging_dir=args.packaging_dir,
            zip_out=args.zip_out,
        )
        errors = verify_zip_hashes(args.zip_out)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(f"OK: built and verified {args.zip_out}")
        did_work = True

    if args.verify_zip is not None:
        errors = verify_zip_hashes(args.verify_zip)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(f"OK: verified {args.verify_zip}")
        did_work = True

    if args.sha256sums_out is not None:
        if not args.hash_file:
            parser.error("--sha256sums-out requires at least one --hash-file")
        write_unified_sha256sums(args.hash_file, args.sha256sums_out)
        print(f"OK: wrote {args.sha256sums_out} ({len(args.hash_file)} artifacts)")
        did_work = True

    if not did_work:
        parser.error("specify --zip-out, --verify-zip, and/or --sha256sums-out")

    return 0


if __name__ == "__main__":
    sys.exit(main())
