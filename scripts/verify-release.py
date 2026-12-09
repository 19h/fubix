#!/usr/bin/env python3
"""Fail closed on asset mismatch or release-version downgrade."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys


def is_root_manifest_or_sig(dist: Path, path: Path) -> bool:
    if path.parent != dist:
        return False
    return path.name == "release-manifest.json" or (
        path.name.startswith("release-manifest.") and path.name.endswith(".sig")
    )


def parse_version(value: object) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
    """Parse SemVer major.minor.patch[-prerelease] for monotonic ordering."""
    if not isinstance(value, str) or not value or not value.isascii():
        raise SystemExit(f"invalid release version: {value}")
    if "+" in value:
        raise SystemExit(f"invalid release version (build metadata not permitted): {value}")
    core, _, prerelease = value.partition("-")
    pieces = core.split(".")
    if len(pieces) != 3 or any(not piece.isdecimal() or (len(piece) > 1 and piece.startswith("0")) for piece in pieces):
        raise SystemExit(f"invalid release version: {value}")
    major, minor, patch = (int(p) for p in pieces)
    if not prerelease:
        return (major, minor, patch, 1, ())
    pre_parts: list[tuple[int, int | str]] = []
    for ident in prerelease.split("."):
        if not ident or not all(c.isalnum() or c == "-" for c in ident):
            raise SystemExit(f"invalid release version: {value}")
        if ident.isdecimal():
            if len(ident) > 1 and ident.startswith("0"):
                raise SystemExit(f"invalid release version: {value}")
            pre_parts.append((0, int(ident)))
        else:
            pre_parts.append((1, ident))
    return (major, minor, patch, 0, tuple(pre_parts))


if len(sys.argv) not in (2, 3):
    raise SystemExit("usage: verify-release.py DIST [MINIMUM_VERSION]")
dist = Path(sys.argv[1]).resolve()
manifest_file = dist / "release-manifest.json"
if manifest_file.is_symlink() or not manifest_file.is_file():
    raise SystemExit("release manifest is missing or not a regular file")
raw = manifest_file.read_bytes()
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
    "web/worker.js",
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
epoch = manifest.get("source_date_epoch")
if type(epoch) is not int or epoch < 0:
    raise SystemExit("release manifest has an invalid source epoch")

current = parse_version(manifest.get("package_version"))
if current[:3] >= (0, 10, 1):
    required.update({
        "fubix-witnessd",
        "web/source.zip",
        "fubix-cli-sbom.json",
        "fubix-server-sbom.json",
        "fubix-witness-sbom.json",
        "fubix-web-sbom.json",
        "fubix-firefox.zip",
        "fubix-chrome.zip",
    })
if len(sys.argv) == 3 and current < parse_version(sys.argv[2]):
    raise SystemExit("release downgrade rejected")

declared: set[str] = set()
assets = manifest.get("assets")
if not isinstance(assets, list):
    raise SystemExit("release manifest has no asset list")
for asset in assets:
    if not isinstance(asset, dict):
        raise SystemExit("invalid release asset entry")
    relative = asset.get("path")
    expected_size = asset.get("size")
    expected_sha256 = asset.get("sha256")
    if (
        not isinstance(relative, str)
        or type(expected_size) is not int
        or expected_size < 0
        or not isinstance(expected_sha256, str)
    ):
        raise SystemExit("invalid release asset entry")
    rel_path = PurePosixPath(relative)
    if (
        rel_path.is_absolute()
        or not rel_path.parts
        or any(part in ("", ".", "..") for part in rel_path.parts)
        or relative in declared
    ):
        raise SystemExit(f"invalid release asset path: {relative}")
    # Check every component without following symlinks.
    cursor = dist
    for part in rel_path.parts[:-1]:
        cursor = cursor / part
        if not cursor.exists() or cursor.is_symlink() or not cursor.is_dir():
            raise SystemExit(f"invalid release asset path: {relative}")
    path = cursor / rel_path.parts[-1]
    if not path.exists() or path.is_symlink() or not stat.S_ISREG(path.lstat().st_mode):
        raise SystemExit(f"invalid release asset path: {relative}")
    payload = path.read_bytes()
    if len(payload) != expected_size or hashlib.sha256(payload).hexdigest() != expected_sha256:
        raise SystemExit(f"release asset mismatch: {relative}")
    declared.add(relative)

missing = required - declared
if missing:
    raise SystemExit(f"release manifest is missing required assets: {', '.join(sorted(missing))}")

actual: set[str] = set()
for dirpath, dirnames, filenames in os.walk(dist, followlinks=False):
    current_dir = Path(dirpath)
    for dname in dirnames:
        dpath = current_dir / dname
        if dpath.is_symlink():
            raise SystemExit(f"release tree contains a symlink directory: {dpath.relative_to(dist).as_posix()}")
    for fname in filenames:
        fpath = current_dir / fname
        st = fpath.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"release tree contains a non-regular file: {fpath.relative_to(dist).as_posix()}")
        if is_root_manifest_or_sig(dist, fpath):
            continue
        actual.add(fpath.relative_to(dist).as_posix())

if actual != declared:
    raise SystemExit("release tree contains an unsigned or missing asset")
print(f"verified release {manifest['package_version']} ({len(declared)} assets)")
