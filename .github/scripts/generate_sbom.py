#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate a deterministic CycloneDX 1.5 JSON SBOM from `cargo metadata`."""

from __future__ import annotations

import argparse
import hashlib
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


def make_purl(name: str, version: str) -> str:
    return f"pkg:cargo/{name}@{version}"


def build_cyclonedx(metadata: dict[str, Any]) -> dict[str, Any]:
    packages_by_id: dict[str, dict[str, Any]] = {
        pkg["id"]: pkg for pkg in metadata.get("packages", [])
    }
    workspace_members = set(metadata.get("workspace_members", []))

    root_pkg = None
    for pkg in packages_by_id.values():
        if pkg["name"] == "pacgate" and pkg["id"] in workspace_members:
            root_pkg = pkg
            break
    if root_pkg is None:
        raise ValueError("Root workspace package 'pacgate' not found in cargo metadata")

    components: list[dict[str, Any]] = []
    for pkg in sorted(packages_by_id.values(), key=lambda p: (p["name"], p["version"])):
        if pkg["id"] == root_pkg["id"]:
            continue
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": make_purl(pkg["name"], pkg["version"]),
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": make_purl(pkg["name"], pkg["version"]),
        }
        if pkg.get("license"):
            comp["licenses"] = [{"license": {"id": pkg["license"]}}]
        if pkg.get("source") is None:
            comp["properties"] = [{"name": "pacgate:workspace-member", "value": "true"}]
        components.append(comp)

    resolve_nodes = metadata.get("resolve", {}).get("nodes", [])
    deps: list[dict[str, Any]] = []
    for node in sorted(resolve_nodes, key=lambda n: n["id"]):
        pkg = packages_by_id.get(node["id"])
        if pkg is None:
            continue
        depends_on = sorted(
            make_purl(packages_by_id[dep_id]["name"], packages_by_id[dep_id]["version"])
            for dep_id in node.get("dependencies", [])
            if dep_id in packages_by_id
        )
        deps.append(
            {
                "ref": make_purl(pkg["name"], pkg["version"]),
                "dependsOn": depends_on,
            }
        )

    root_purl = make_purl(root_pkg["name"], root_pkg["version"])
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": root_purl,
                "name": root_pkg["name"],
                "version": root_pkg["version"],
                "purl": root_purl,
                "licenses": [{"license": {"id": root_pkg.get("license", "Apache-2.0")}}],
            }
        },
        "components": components,
        "dependencies": deps,
    }
    return bom


def write_sha256sums(files: list[Path], out_path: Path) -> None:
    lines: list[str] = []
    for file_path in sorted(files, key=lambda p: p.name):
        digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {file_path.name}\n")
    out_path.write_text("".join(lines), encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata-file", type=Path, default=None)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sha256sums", type=Path, default=None)
    parser.add_argument("--hash-file", type=Path, action="append", default=[])
    args = parser.parse_args(argv)

    metadata = load_cargo_metadata(args.metadata_file)
    bom = build_cyclonedx(metadata)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8", newline="\n")

    if args.sha256sums is not None:
        hash_targets = [args.output, *args.hash_file]
        write_sha256sums(hash_targets, args.sha256sums)

    return 0


if __name__ == "__main__":
    sys.exit(main())
