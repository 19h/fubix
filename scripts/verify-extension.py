"""Compare the contents of a vendor-distributed extension with a verified release ZIP."""
import argparse
import hashlib
from pathlib import Path
import struct
import zipfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("release", type=Path)
parser.add_argument("download", type=Path)
args = parser.parse_args()
firefox = args.release.name == "fubix-firefox.zip"
if not firefox and args.release.name != "fubix-chrome.zip":
    parser.error("select the staged Firefox or Chrome ZIP")
with args.download.open("rb") as file:
    if not firefox:
        header = file.read(12)
        if len(header) != 12 or header[:8] != b"Cr24\x03\x00\x00\x00":
            parser.error("expected a CRX3 container")
        file.seek(struct.unpack("<I", header[8:])[0], 1)
    if file.read(4) != b"PK\x03\x04":
        parser.error("invalid extension archive")

def digests(path, ignored):
    result = {}
    seen = set()
    with zipfile.ZipFile(path) as archive:
        for entry in archive.infolist():
            name = entry.filename
            if (name in seen or "\\" in name or name.startswith("/") or
                    any(p in (".", "..", "") for p in name.rstrip("/").split("/"))):
                parser.error("invalid or duplicate package entry")
            seen.add(name)
            if entry.is_dir() or name in ignored:
                continue
            with archive.open(entry) as content:
                result[name] = hashlib.file_digest(content, "sha256").digest()
    return result

metadata = {"META-INF/mozilla.rsa", "META-INF/mozilla.sf", "META-INF/manifest.mf",
            "META-INF/cose.manifest", "META-INF/cose.sig"} if firefox else {"_metadata/verified_contents.json"}
expected = digests(args.release, set())
actual = digests(args.download, metadata)
if expected != actual:
    changed = sorted(name for name in expected.keys() | actual.keys() if expected.get(name) != actual.get(name))
    parser.error("release payload mismatch in " + ", ".join(changed))
print(f"Matched {len(actual)} files against {args.release.name}. Verify the vendor signature and ID in the browser.")
