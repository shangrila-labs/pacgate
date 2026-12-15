#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify that the pacgate Cargo workspace has strictly zero external crate dependencies."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


def load_cargo_metadata(metadata_file: Path | None) -> dict[str, Any]:
    if metadata_file is not None:
        return json.loads(metadata_file.read_text(encoding="utf-8"))
    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def find_external_packages(metadata: dict[str, Any]) -> list[str]:
    workspace_members = set(metadata.get("workspace_members", []))
    external: list[str] = []
    for pkg in metadata.get("packages", []):
        if pkg.get("source") is not None or pkg.get("id") not in workspace_members:
            external.append(f"{pkg.get('name')}@{pkg.get('version')} ({pkg.get('source')})")
    return sorted(external)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata-file", type=Path, default=None)
    args = parser.parse_args(argv)

    metadata = load_cargo_metadata(args.metadata_file)
    packages = metadata.get("packages", [])
    if not packages:
        print("ERROR: cargo metadata returned zero packages", file=sys.stderr)
        return 1

    external = find_external_packages(metadata)
    if external:
        print("ERROR: external crate dependencies detected (zero-dependency policy):", file=sys.stderr)
        for item in external:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(f"OK: {len(packages)} workspace packages verified, 0 external dependencies.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
