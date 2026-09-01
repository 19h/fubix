#!/usr/bin/env python3
"""Fail closed on asset mismatch or release-version downgrade."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys


if len(sys.argv) not in (2, 3):
    raise SystemExit("usage: verify-release.py DIST [MINIMUM_VERSION]")
dist = Path(sys.argv[1]).resolve()
raw = (dist / "release-manifest.json").read_bytes()
manifest = json.loads(raw)
canonical = json.dumps(manifest, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"
if raw != canonical:
    raise SystemExit("release manifest is not canonical")
if manifest.get("manifest_version") != 2 or manifest.get("protocol_version") != 10:
    raise SystemExit("unsupported release manifest")

required = {
    "fubix",
    "fubixd",
    "web/app.css",
    "web/app.js",
    "web/favicon.svg",
    "web/fubix_web.wasm",
    "web/index.html",
    "web/storage.js",
    "web/security-headers.txt",
}
for field in ("rustc", "linker", "source_revision", "source_tree", "source_repository"):
    if not isinstance(manifest.get(field), str) or not manifest[field]:
        raise SystemExit(f"release manifest has no {field}")
for field in ("source_revision", "source_tree", "build_workflow_sha256"):
    value = manifest.get(field)
    expected_lengths = {64} if field == "build_workflow_sha256" else {40, 64}
    if (
        not isinstance(value, str)
        or len(value) not in expected_lengths
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise SystemExit(f"release manifest has an invalid {field}")
if not isinstance(manifest.get("source_date_epoch"), int) or manifest["source_date_epoch"] < 0:
    raise SystemExit("release manifest has an invalid source epoch")

def version(value: str) -> tuple[int, int, int]:
    pieces = value.split(".")
    if len(pieces) != 3 or any(not piece.isdecimal() for piece in pieces):
        raise SystemExit(f"invalid release version: {value}")
    return tuple(map(int, pieces))

current = version(manifest["package_version"])
if len(sys.argv) == 3 and current < version(sys.argv[2]):
    raise SystemExit("release downgrade rejected")

declared = set()
assets = manifest.get("assets")
if not isinstance(assets, list):
    raise SystemExit("release manifest has no asset list")
for asset in assets:
    if not isinstance(asset, dict):
        raise SystemExit("invalid release asset entry")
    relative = asset["path"]
    path = (dist / relative).resolve()
    if dist not in path.parents or not path.is_file() or relative in declared:
        raise SystemExit(f"invalid release asset path: {relative}")
    payload = path.read_bytes()
    if len(payload) != asset["size"] or hashlib.sha256(payload).hexdigest() != asset["sha256"]:
        raise SystemExit(f"release asset mismatch: {relative}")
    declared.add(relative)

missing = required - declared
if missing:
    raise SystemExit(f"release manifest is missing required assets: {', '.join(sorted(missing))}")

actual = {
    path.relative_to(dist).as_posix()
    for path in dist.rglob("*")
    if path.is_file()
    and path.name != "release-manifest.json"
    and not (path.name.startswith("release-manifest.") and path.name.endswith(".sig"))
}
if actual != declared:
    raise SystemExit("release tree contains an unsigned or missing asset")
print(f"verified release {manifest['package_version']} ({len(declared)} assets)")
