#!/usr/bin/env python3
"""Package the independently installable clients from the staged, verified shell."""
import json
from pathlib import Path
import sys
import tomllib
import zipfile

root = Path(__file__).resolve().parents[1]
dist = Path(sys.argv[1])
version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
for browser in ("firefox", "chrome"):
    manifest = {
        "manifest_version": 3, "name": "fubix", "version": version,
        "description": "Open encrypted Drops inside the installed client.",
        "action": {"default_title": "Open fubix"},
        "background": ({"scripts": ["launch.js"]} if browser == "firefox"
                       else {"service_worker": "launch.js"}),
        "optional_host_permissions": ["https://*/*"],
        "content_security_policy": {"extension_pages":
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; "
            "style-src 'self'; img-src 'self' data:; connect-src 'self' https:; object-src 'none'"},
    }
    if browser == "firefox":
        manifest["browser_specific_settings"] = {
            "gecko": {"id": "fubix@19h.github.io", "strict_min_version": "140.0",
                      "data_collection_permissions": {"required": ["websiteContent"]}},
            "gecko_android": {"strict_min_version": "142.0"},
        }
    assets = {"manifest.json": json.dumps(manifest, sort_keys=True).encode()}
    for name in ("app.js", "worker.js", "storage.js", "app.css", "index.html", "favicon.svg", "fubix_web.wasm"):
        assets[name] = (dist / "web" / name).read_bytes()
    for path in (root / "extension").iterdir():
        if path.name in ("connect.html", "connect.js", "launch.js"):
            assets[path.name] = path.read_bytes()
    with zipfile.ZipFile(dist / f"fubix-{browser}.zip", "w") as archive:
        for name, payload in sorted(assets.items()):
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, payload)
