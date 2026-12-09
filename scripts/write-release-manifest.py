#!/usr/bin/env python3
"""Write the canonical fubix v10 release manifest for an already staged tree."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys


def fail(message: str) -> "NoReturn":
    raise SystemExit(message)


def is_root_manifest_or_sig(dist: Path, path: Path) -> bool:
    if path.parent != dist:
        return False
    return path.name == "release-manifest.json" or (
        path.name.startswith("release-manifest.") and path.name.endswith(".sig")
    )


if len(sys.argv) != 2:
    fail("usage: write-release-manifest.py DIST_DIRECTORY")

dist = Path(sys.argv[1]).resolve()
required = {
    "fubix",
    "fubixd",
    "fubix-witnessd",
    "web/source.zip",
    "fubix-cli-sbom.json",
    "fubix-server-sbom.json",
    "fubix-witness-sbom.json",
    "fubix-web-sbom.json",
    "fubix-firefox.zip",
    "fubix-chrome.zip",
    "web/app.css",
    "web/app.js",
    "web/favicon.svg",
    "web/fubix_web.wasm",
    "web/index.html",
    "web/storage.js",
    "web/worker.js",
    "web/security-headers.txt",
}

files: set[str] = set()
for dirpath, dirnames, filenames in os.walk(dist, followlinks=False):
    current = Path(dirpath)
    for dname in dirnames:
        dpath = current / dname
        if dpath.is_symlink():
            fail(f"release tree contains a symlink directory: {dpath.relative_to(dist).as_posix()}")
    for fname in filenames:
        fpath = current / fname
        st = fpath.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            fail(f"release tree contains a non-regular file: {fpath.relative_to(dist).as_posix()}")
        if is_root_manifest_or_sig(dist, fpath):
            continue
        files.add(fpath.relative_to(dist).as_posix())

missing = required - files
if missing:
    fail(f"release staging tree is incomplete: {', '.join(sorted(missing))}")

revision = os.environ.get("FUBIX_SOURCE_REVISION", "")
epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
rustc = os.environ.get("FUBIX_RUSTC_ID", "")
linker = os.environ.get("FUBIX_LINKER_ID", "")
version = os.environ.get("FUBIX_PACKAGE_VERSION", "")
source_tree = os.environ.get("FUBIX_SOURCE_TREE", "")
source_repository = os.environ.get("FUBIX_SOURCE_REPOSITORY", "")
workflow = os.environ.get("FUBIX_BUILD_WORKFLOW_SHA256", "")
if not all((revision, epoch, rustc, linker, version, source_tree, source_repository, workflow)):
    fail("release identity environment is incomplete")
if not epoch.isascii() or not epoch.isdecimal():
    fail("SOURCE_DATE_EPOCH must be an unsigned decimal integer")

assets = []
for relative in sorted(files):
    path = dist / relative
    payload = path.read_bytes()
    assets.append(
        {
            "path": relative,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
        }
    )

manifest = {
    "assets": assets,
    "linker": linker,
    "build_workflow_sha256": workflow,
    "manifest_version": 2,
    "package_version": version,
    "protocol_version": 10,
    "rustc": rustc,
    "source_date_epoch": int(epoch),
    "source_revision": revision,
    "source_repository": source_repository,
    "source_tree": source_tree,
}
encoded = json.dumps(manifest, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
(dist / "release-manifest.json").write_text(encoded + "\n", encoding="ascii", newline="\n")
