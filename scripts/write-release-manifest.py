#!/usr/bin/env python3
"""Write the canonical fubix v5 release manifest for an already staged tree."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys


def fail(message: str) -> "NoReturn":
    raise SystemExit(message)


if len(sys.argv) != 2:
    fail("usage: write-release-manifest.py DIST_DIRECTORY")

dist = Path(sys.argv[1]).resolve()
required = {
    "fubix",
    "fubixd",
    "web/app.css",
    "web/app.js",
    "web/favicon.svg",
    "web/fubix_web.wasm",
    "web/index.html",
    "web/security-headers.txt",
}
files = {
    path.relative_to(dist).as_posix()
    for path in dist.rglob("*")
    if path.is_file()
    and path.name != "release-manifest.json"
    and not (path.name.startswith("release-manifest.") and path.name.endswith(".sig"))
}
missing = required - files
if missing:
    fail(f"release staging tree is incomplete: {', '.join(sorted(missing))}")

revision = os.environ.get("FUBIX_SOURCE_REVISION", "")
epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
rustc = os.environ.get("FUBIX_RUSTC_ID", "")
linker = os.environ.get("FUBIX_LINKER_ID", "")
version = os.environ.get("FUBIX_PACKAGE_VERSION", "")
if not all((revision, epoch, rustc, linker, version)):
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
    "manifest_version": 1,
    "package_version": version,
    "protocol_version": 5,
    "rustc": rustc,
    "source_date_epoch": int(epoch),
    "source_revision": revision,
}
encoded = json.dumps(manifest, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
(dist / "release-manifest.json").write_text(encoded + "\n", encoding="ascii", newline="\n")
