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
done

for build in first second; do
  python3 - "$scratch/dist-$build" > "$scratch/$build-files" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
for path in sorted(root.rglob("*")):
    if path.is_file():
        print(path.relative_to(root).as_posix())
PY
done
cmp "$scratch/first-files" "$scratch/second-files"
while IFS= read -r relative; do
  cmp "$scratch/dist-first/$relative" "$scratch/dist-second/$relative"
done < "$scratch/first-files"

if [[ $# -eq 1 ]]; then
  destination="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve())' "$1")"
  if [[ -e "$destination" ]] && [[ -n "$(find "$destination" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
    printf 'refusing to overwrite non-empty release directory: %s\n' "$destination" >&2
    exit 2
  fi
  mkdir -p "$destination"
  cp -a "$scratch/dist-first/." "$destination/"
fi
printf 'reproducible release: every staged byte matched across two clean builds\n'
