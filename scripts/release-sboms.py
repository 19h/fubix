#!/usr/bin/env python3
"""Generate canonical CycloneDX reports from the clean release source export."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

dist = Path(sys.argv[1]).resolve()
host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
    ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
stamp = datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), timezone.utc).isoformat().replace("+00:00", "Z")
with tempfile.TemporaryDirectory() as tmp:
    with zipfile.ZipFile(dist / "web/source.zip") as archive:
        archive.extractall(tmp)
    root = Path(tmp) / "fubix"
    targets = {
        host: {"cli": "fubix_bin", "server": "fubixd_bin", "witness": "fubix-witnessd_bin"},
        "wasm32-unknown-unknown": {"web": "fubix_web_cdylib-rlib"},
    }
    for target, binaries in targets.items():
        subprocess.run(["cargo", "cyclonedx", "--manifest-path", "Cargo.toml", "--format", "json",
                        "--spec-version", "1.5", "--target", target, "--all-features",
                        "--describe", "binaries", "-q"], cwd=root, check=True)
        for package, binary in binaries.items():
            raw = (root / f"crates/fubix-{package}/{binary}.cdx.json").read_text()
            report = json.loads(raw.replace(root.as_uri() + "/", "file:///usr/src/fubix/"))
            report.pop("serialNumber", None)
            report["metadata"]["timestamp"] = stamp
            for field in ("components", "dependencies"):
                report[field].sort(key=lambda obj: obj.get("bom-ref", obj.get("ref")))
            for dep in report["dependencies"]:
                dep.get("dependsOn", []).sort()
            (dist / f"fubix-{package}-sbom.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
