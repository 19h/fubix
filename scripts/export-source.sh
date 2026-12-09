#!/usr/bin/env bash
# Export exactly the committed source tree, without VCS or operational state.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
format=directory
if [[ $# -eq 2 && "$1" == --zip ]]; then
  format=zip
  shift
fi
if [[ $# -ne 1 ]]; then
  printf 'usage: %s OUTPUT_DIRECTORY | --zip OUTPUT_ZIP\n' "$0" >&2
  exit 2
fi
output="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).absolute())' "$1")"
if [[ "$format" == zip && ( -e "$output" || -L "$output" ) ]]; then
  printf 'refusing to overwrite existing source ZIP: %s\n' "$output" >&2
  exit 2
fi
if [[ "$format" == directory && ( -e "$output" || -L "$output" ) ]] &&
   { [[ ! -d "$output" ]] || [[ -n "$(find "$output" -mindepth 1 -print -quit 2>/dev/null)" ]]; }; then
  printf 'refusing to overwrite non-empty export directory or non-directory: %s\n' "$output" >&2
  exit 2
fi
cd "$root"
revision="$(git rev-parse --verify HEAD)"
# Keep the export surface explicit. A newly committed operator file or
# top-level data directory is not silently promoted into a source release.
allow=(
  .cargo .github .gitattributes .gitignore CHANGELOG.md CONTRIBUTING.md Cargo.lock Cargo.toml
  LICENSE README.md SECURITY.md crates deny.toml deploy docs extension formal fuzz
  release rust-toolchain.toml scripts web
)
selected=()
for path in "${allow[@]}"; do
  if git cat-file -e "$revision:$path" 2>/dev/null; then
    selected+=("$path")
  fi
done
if [[ ${#selected[@]} -eq 0 ]]; then
  printf 'source tree contains no allowlisted paths\n' >&2
  exit 2
fi
# Validate committed names before extraction, including directory components.
# A case-insensitive checkout can hide a duplicate even from `git diff`.
python3 - "$revision" "${selected[@]}" <<'PY'
from pathlib import PurePosixPath
import subprocess
import sys
import unicodedata

paths = subprocess.check_output(
    ["git", "ls-tree", "-r", "-z", "--name-only", sys.argv[1], "--", *sys.argv[2:]]
).decode("utf-8").split("\0")[:-1]
seen = {}
for path in paths:
    parts = PurePosixPath(path).parts
    if (any(part.casefold() in {"__pycache__", "fubix-data", ".ds_store", "__macosx"}
            or part.startswith("._") for part in parts)
            or PurePosixPath(path).suffix.casefold() in {".pyc", ".pyo", ".redb", ".sqlite", ".sqlite3"}):
        sys.exit(f"source tree contains prohibited generated or operational state: {path}")
    for end in range(1, len(parts) + 1):
        prefix = "/".join(parts[:end])
        portable = unicodedata.normalize("NFC", prefix).casefold()
        previous = seen.setdefault(portable, prefix)
        if previous != prefix:
            sys.exit(f"source tree contains case/normalization-colliding paths: {previous}, {prefix}")
PY
if ! git diff --quiet --ignore-submodules -- ||
   ! git diff --cached --quiet --ignore-submodules "$revision" -- ||
   [[ -n "$(git ls-files --others --exclude-standard)" ]]; then
  printf 'source export requires a clean, committed source tree\n' >&2
  exit 2
fi
if [[ "$format" == zip ]]; then
  # Git writes committed blobs directly: Finder/resource-fork metadata never
  # enters the ZIP. Validate the completed archive before publishing its name.
  python3 - "$output" "$revision" "${selected[@]}" <<'PY'
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

output = Path(sys.argv[1])
output.parent.mkdir(parents=True, exist_ok=True)
with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".fubix-source-", suffix=".zip") as archive:
    subprocess.run(
        ["git", "-c", "core.attributesFile=/dev/null", "archive", "--format=zip",
         "--prefix=fubix/", sys.argv[2], "--", *sys.argv[3:]],
        stdout=archive, check=True, env={**os.environ, "TZ": "UTC"},
    )
    with zipfile.ZipFile(archive.name) as completed:
        if completed.testzip() is not None:
            sys.exit("source ZIP failed CRC validation")
    # Same-directory hard link publishes the completed bytes atomically and
    # fails if any file, directory, or symlink occupies the destination.
    os.link(archive.name, output)
PY
else
  mkdir -p "$output"
  git -c core.attributesFile=/dev/null archive --format=tar "$revision" -- "${selected[@]}" | tar -xf - -C "$output"
fi
printf 'exported commit %s tree %s\n' \
  "$revision" "$(git rev-parse --verify "$revision^{tree}")"
