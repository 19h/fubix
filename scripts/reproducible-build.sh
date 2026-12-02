#!/usr/bin/env bash
# Rebuild twice in isolated target directories and require byte-identical output.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH is required}"
: "${FUBIX_SOURCE_REVISION:?FUBIX_SOURCE_REVISION is required}"
scratch="$(mktemp -d)"
cleanup() {
  rm -rf -- "$scratch"
}
trap cleanup EXIT

for build in first second; do
  CARGO_TARGET_DIR="$scratch/target-$build" \
    "$root/scripts/stage-release.sh" "$scratch/dist-$build"
  "$root/scripts/verify-release.py" "$scratch/dist-$build"
done

python3 - "$scratch/dist-first" "$scratch/dist-second" <<'PY'
import pathlib, sys

first, second = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
files_a = sorted(p.relative_to(first).as_posix() for p in first.rglob("*") if p.is_file())
files_b = sorted(p.relative_to(second).as_posix() for p in second.rglob("*") if p.is_file())
if files_a != files_b:
    raise SystemExit(f"file list mismatch: {files_a} != {files_b}")
for rel in files_a:
    if (first / rel).read_bytes() != (second / rel).read_bytes():
        raise SystemExit(f"non-reproducible byte mismatch in {rel}")
PY

if [[ $# -eq 1 ]]; then
  destination="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).absolute())' "$1")"
  if [[ -e "$destination" ]] && [[ -n "$(find "$destination" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
    printf 'refusing to overwrite non-empty release directory: %s\n' "$destination" >&2
    exit 2
  fi
  mkdir -p "$destination"
  cp -a "$scratch/dist-first/." "$destination/"
fi
printf 'reproducible release: every staged byte matched across two clean builds\n'
