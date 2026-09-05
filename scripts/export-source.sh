#!/usr/bin/env bash
# Export exactly the committed source tree, without VCS or operational state.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 1 ]]; then
  printf 'usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi
output="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve())' "$1")"
if [[ -e "$output" ]] && [[ -n "$(find "$output" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
  printf 'refusing to overwrite non-empty export directory: %s\n' "$output" >&2
  exit 2
fi
cd "$root"
# Keep the export surface explicit. A newly committed operator file or
# top-level data directory is not silently promoted into a source release.
allow=(
  .cargo .github .gitattributes .gitignore Cargo.lock Cargo.toml README.md crates deny.toml
  docs formal mockup release rust-toolchain.toml scripts web
)
selected=()
for path in "${allow[@]}"; do
  if git cat-file -e "HEAD:$path" 2>/dev/null; then
    selected+=("$path")
  fi
done
if [[ ${#selected[@]} -eq 0 ]]; then
  printf 'source tree contains no allowlisted paths\n' >&2
  exit 2
fi
# Validate committed names before extraction, including directory components.
# A case-insensitive checkout can hide a duplicate even from `git diff`.
python3 - "${selected[@]}" <<'PY'
from pathlib import PurePosixPath
import subprocess
import sys
import unicodedata

paths = subprocess.check_output(
    ["git", "ls-tree", "-r", "-z", "--name-only", "HEAD", "--", *sys.argv[1:]]
).decode("utf-8").split("\0")[:-1]
seen = {}
for path in paths:
    parts = PurePosixPath(path).parts
    if (any(part.casefold() in {"__pycache__", "fubix-data", ".ds_store"} for part in parts)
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
   ! git diff --cached --quiet --ignore-submodules -- ||
   [[ -n "$(git ls-files --others --exclude-standard)" ]]; then
  printf 'source export requires a clean, committed source tree\n' >&2
  exit 2
fi
mkdir -p "$output"
git archive --format=tar HEAD -- "${selected[@]}" | tar -xf - -C "$output"
printf 'exported commit %s tree %s\n' \
  "$(git rev-parse --verify HEAD)" "$(git rev-parse --verify 'HEAD^{tree}')"
