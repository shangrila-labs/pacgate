#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for repository CI scripts and release-please configuration."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import check_windows_imports  # noqa: E402
import check_zero_deps  # noqa: E402
import generate_sbom  # noqa: E402
import package_windows  # noqa: E402


def build_minimal_pe32plus(dll_names: list[str]) -> bytes:
    """Build a synthetic PE32+ binary with an import table listing `dll_names`."""
    pe_offset = 0x80
    opt_size = 0xF0  # Standard PE32+ optional header with 16 data directories
    sec_table_offset = pe_offset + 24 + opt_size
    sec_rva = 0x1000
    sec_raw_ptr = 0x200

    # Layout inside the single .rdata section:
    # - Import descriptors: (len(dll_names) + 1) * 20 bytes
    # - Null-terminated ASCII DLL name strings right after descriptors
    desc_bytes = bytearray()
    strings_offset_in_sec = (len(dll_names) + 1) * 20
    string_bytes = bytearray()
    for name in dll_names:
        name_rva = sec_rva + strings_offset_in_sec + len(string_bytes)
        string_bytes.extend(name.encode("ascii") + b"\x00")
        desc_bytes.extend(struct.pack("<IIIII", 0, 0, 0, name_rva, 0x1))
    desc_bytes.extend(b"\x00" * 20)
    sec_data = bytes(desc_bytes + string_bytes)

    buf = bytearray(sec_raw_ptr)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_offset)
    buf[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_offset + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x0022)
    opt_offset = pe_offset + 24
    struct.pack_into("<H", buf, opt_offset, 0x20B)
    struct.pack_into("<II", buf, opt_offset + 120, sec_rva, len(desc_bytes))
    buf[sec_table_offset : sec_table_offset + 8] = b".rdata\x00\x00"
    struct.pack_into(
        "<IIII",
        buf,
        sec_table_offset + 8,
        len(sec_data),
        sec_rva,
        len(sec_data),
        sec_raw_ptr,
    )
    buf.extend(sec_data)
    return bytes(buf)


SAMPLE_METADATA = {
    "workspace_members": [
        "path+file:///repo#pacgate@0.0.0",
        "path+file:///repo/crates/pacgate-core#0.0.0",
    ],
    "packages": [
        {
            "id": "path+file:///repo#pacgate@0.0.0",
            "name": "pacgate",
            "version": "0.0.0",
            "license": "Apache-2.0",
            "source": None,
        },
        {
            "id": "path+file:///repo/crates/pacgate-core#0.0.0",
            "name": "pacgate-core",
            "version": "0.0.0",
            "license": "Apache-2.0",
            "source": None,
        },
    ],
    "resolve": {
        "nodes": [
            {
                "id": "path+file:///repo#pacgate@0.0.0",
                "dependencies": ["path+file:///repo/crates/pacgate-core#0.0.0"],
            },
            {
                "id": "path+file:///repo/crates/pacgate-core#0.0.0",
                "dependencies": [],
            },
        ]
    },
}


class ZeroDepsTests(unittest.TestCase):
    def test_accepts_workspace_only_metadata(self) -> None:
        self.assertEqual(check_zero_deps.find_external_packages(SAMPLE_METADATA), [])

    def test_rejects_external_crates_io_dependency(self) -> None:
        mutated = json.loads(json.dumps(SAMPLE_METADATA))
        mutated["packages"].append(
            {
                "id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0",
                "name": "serde",
                "version": "1.0.0",
                "source": "registry+https://github.com/rust-lang/crates.io-index",
            }
        )
        external = check_zero_deps.find_external_packages(mutated)
        self.assertEqual(len(external), 1)
        self.assertIn("serde@1.0.0", external[0])


class SbomTests(unittest.TestCase):
    def test_builds_valid_cyclonedx_and_sha256sums(self) -> None:
        bom = generate_sbom.build_cyclonedx(SAMPLE_METADATA)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.5")
        self.assertEqual(bom["metadata"]["component"]["name"], "pacgate")
        self.assertEqual(len(bom["components"]), 1)
        self.assertEqual(bom["components"][0]["name"], "pacgate-core")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            meta_file = tmp_path / "meta.json"
            out_file = tmp_path / "pacgate.cdx.json"
            sums_file = tmp_path / "SHA256SUMS.txt"
            meta_file.write_text(json.dumps(SAMPLE_METADATA), encoding="utf-8")

            rc = generate_sbom.main(
                [
                    "--metadata-file",
                    str(meta_file),
                    "--output",
                    str(out_file),
                    "--sha256sums",
                    str(sums_file),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.is_file())
            self.assertNotIn(b"\r", out_file.read_bytes())
            sums_bytes = sums_file.read_bytes()
            self.assertNotIn(b"\r", sums_bytes)
            self.assertIn("pacgate.cdx.json", sums_bytes.decode("utf-8"))


class WindowsImportsTests(unittest.TestCase):
    def test_accepts_static_crt_os_dlls(self) -> None:
        pe = build_minimal_pe32plus(
            ["KERNEL32.dll", "WS2_32.dll", "WINHTTP.dll", "SECUR32.dll", "USER32.dll"]
        )
        dlls = check_windows_imports.parse_pe32plus_imports(pe)
        self.assertEqual(
            dlls, ["KERNEL32.dll", "SECUR32.dll", "USER32.dll", "WINHTTP.dll", "WS2_32.dll"]
        )
        self.assertEqual(check_windows_imports.validate_dlls(dlls), [])

    def test_rejects_dynamic_vcruntime_and_unknown_dlls(self) -> None:
        pe = build_minimal_pe32plus(["KERNEL32.dll", "VCRUNTIME140.dll", "libssl-3.dll"])
        dlls = check_windows_imports.parse_pe32plus_imports(pe)
        errors = check_windows_imports.validate_dlls(dlls)
        self.assertEqual(len(errors), 2)
        self.assertTrue(any("VCRUNTIME140.dll" in e for e in errors))
        self.assertTrue(any("libssl-3.dll" in e for e in errors))


class ReleasePleaseConfigTests(unittest.TestCase):
    def test_config_and_manifest_match_pre_major_policy(self) -> None:
        cfg = json.loads((REPO_ROOT / "release-please-config.json").read_text(encoding="utf-8"))
        manifest = json.loads(
            (REPO_ROOT / ".release-please-manifest.json").read_text(encoding="utf-8")
        )
        cargo_toml = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertEqual(set(manifest.keys()), {"."})
        version = manifest["."]
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertIn(f'version = "{version}"', cargo_toml)
        self.assertEqual(cfg["release-type"], "rust")
        self.assertEqual(cfg["initial-version"], "0.1.0")
        self.assertEqual(cfg["versioning"], "default")
        self.assertTrue(cfg["bump-minor-pre-major"])
        self.assertTrue(cfg["always-update"])
        self.assertNotIn("bump-patch-for-minor-pre-major", cfg)
        self.assertNotIn("release-as", cfg)
        self.assertEqual(cfg["packages"]["."]["package-name"], "pacgate")
        sections = {entry["type"]: entry for entry in cfg["changelog-sections"]}
        self.assertIn("feat", sections)
        self.assertIn("fix", sections)
        self.assertIn("chore", sections)
        self.assertFalse(sections["chore"].get("hidden", True))

    def test_semver_pre_major_calculations(self) -> None:
        """Verify expected SemVer transitions under default + bump-minor-pre-major."""

        def next_version(current: str, commit: str, release_as: str | None = None) -> str:
            if release_as:
                return release_as
            if current == "0.0.0":
                return "0.1.0"
            major, minor, patch = (int(part) for part in current.split("."))
            is_breaking = "!:" in commit or "BREAKING CHANGE:" in commit
            is_feat = commit.startswith("feat")
            if major == 0:
                if is_breaking or is_feat:
                    return f"0.{minor + 1}.0"
                return f"0.{minor}.{patch + 1}"
            if is_breaking:
                return f"{major + 1}.0.0"
            if is_feat:
                return f"{major}.{minor + 1}.0"
            return f"{major}.{minor}.{patch + 1}"

        self.assertEqual(next_version("0.0.0", "feat: initial release"), "0.1.0")
        self.assertEqual(next_version("0.1.0", "fix: handle 407 retry"), "0.1.1")
        self.assertEqual(next_version("0.1.0", "feat: add diagnose probe"), "0.2.0")
        self.assertEqual(next_version("0.1.0", "feat!: tighten allowlist"), "0.2.0")
        self.assertEqual(next_version("0.2.0", "chore: graduate", release_as="1.0.0"), "1.0.0")


class PackagingTests(unittest.TestCase):
    def test_builds_deterministic_zip_and_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            exe = tmp_path / "pacgate.exe"
            sbom = tmp_path / "pacgate.cdx.json"
            exe.write_bytes(b"MZ-SYNTHETIC-PACGATE-EXE")
            sbom.write_text('{"bomFormat": "CycloneDX"}\n', encoding="utf-8")

            zip_a = tmp_path / "bundle-a.zip"
            zip_b = tmp_path / "bundle-b.zip"

            rc_a = package_windows.main(
                [
                    "--exe",
                    str(exe),
                    "--sbom",
                    str(sbom),
                    "--license",
                    str(REPO_ROOT / "LICENSE"),
                    "--notice",
                    str(REPO_ROOT / "NOTICE"),
                    "--packaging-dir",
                    str(REPO_ROOT / "packaging" / "windows"),
                    "--zip-out",
                    str(zip_a),
                ]
            )
            self.assertEqual(rc_a, 0)

            # Rebuilding into a separate path must produce bit-for-bit identical bytes.
            rc_b = package_windows.main(
                [
                    "--exe",
                    str(exe),
                    "--sbom",
                    str(sbom),
                    "--license",
                    str(REPO_ROOT / "LICENSE"),
                    "--notice",
                    str(REPO_ROOT / "NOTICE"),
                    "--packaging-dir",
                    str(REPO_ROOT / "packaging" / "windows"),
                    "--zip-out",
                    str(zip_b),
                ]
            )
            self.assertEqual(rc_b, 0)
            self.assertEqual(zip_a.read_bytes(), zip_b.read_bytes())
            self.assertEqual(package_windows.verify_zip_hashes(zip_a), [])

            with zipfile.ZipFile(zip_a, "r") as zf:
                self.assertEqual(
                    zf.namelist(),
                    [
                        "LICENSE",
                        "NOTICE",
                        "README.txt",
                        "SHA256SUMS.txt",
                        "install.cmd",
                        "pacgate.cdx.json",
                        "pacgate.exe",
                        "uninstall.cmd",
                    ],
                )
                self.assertIn("Copyright 2026 Luis Arias", zf.read("NOTICE").decode("utf-8"))
                for cmd_name in ("install.cmd", "uninstall.cmd", "README.txt"):
                    raw = zf.read(cmd_name)
                    self.assertIn(b"\r\n", raw)
                    self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))
                sums = zf.read("SHA256SUMS.txt")
                self.assertNotIn(b"\r", sums)
                sums_text = sums.decode("utf-8")
                self.assertIn("pacgate.exe", sums_text)
                self.assertIn("NOTICE", sums_text)

            # Tampering with pacgate.exe inside the archive must be caught by verify_zip_hashes.
            tampered = tmp_path / "tampered.zip"
            with zipfile.ZipFile(zip_a, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
                for item in zin.infolist():
                    data = zin.read(item.filename)
                    if item.filename == "pacgate.exe":
                        data = b"MZ-TAMPERED"
                    zout.writestr(item, data)
            errors = package_windows.verify_zip_hashes(tampered)
            self.assertEqual(len(errors), 1)
            self.assertIn("pacgate.exe", errors[0])

    def test_writes_unified_sorted_sha256sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            a = tmp_path / "pacgate-0.2.0-x86_64.msi"
            b = tmp_path / "pacgate-0.2.0-x86_64-pc-windows-msvc.zip"
            c = tmp_path / "pacgate.cdx.json"
            for f, payload in ((a, b"msi"), (b, b"zip"), (c, b"sbom")):
                f.write_bytes(payload)
            out = tmp_path / "SHA256SUMS.txt"
            rc = package_windows.main(
                [
                    "--sha256sums-out",
                    str(out),
                    "--hash-file",
                    str(a),
                    "--hash-file",
                    str(b),
                    "--hash-file",
                    str(c),
                ]
            )
            self.assertEqual(rc, 0)
            lines = out.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 3)
            self.assertEqual(
                [line.split("  ", 1)[1] for line in lines],
                [
                    "pacgate-0.2.0-x86_64-pc-windows-msvc.zip",
                    "pacgate-0.2.0-x86_64.msi",
                    "pacgate.cdx.json",
                ],
            )
            self.assertNotIn(b"\r", out.read_bytes())


if __name__ == "__main__":
    unittest.main()
