#!/usr/bin/env bash
# Export exactly the committed source tree, without VCS or operational state.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 1 ]]; then
  printf 'usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi
output="$(realpath -m "$1")"
if [[ -e "$output" ]] && [[ -n "$(find "$output" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
  printf 'refusing to overwrite non-empty export directory: %s\n' "$output" >&2
  exit 2
fi
cd "$root"
if ! git diff --quiet --ignore-submodules -- ||
   ! git diff --cached --quiet --ignore-submodules -- ||
   [[ -n "$(git ls-files --others --exclude-standard)" ]]; then
  printf 'source export requires a clean, committed source tree\n' >&2
  exit 2
fi

# Keep the export surface explicit. A newly committed operator file or
# top-level data directory is not silently promoted into a source release.
allow=(
  .cargo .github .gitignore Cargo.lock Cargo.toml README.md crates deny.toml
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
while IFS= read -r -d '' path; do
  case "$path" in
    __pycache__/*|*/__pycache__/*|*.pyc|*.pyo|fubix-data/*|*/fubix-data/*|*.redb|*.sqlite|*.sqlite3)
      printf 'source tree contains prohibited generated or operational state: %s\n' "$path" >&2
      exit 2
      ;;
  esac
done < <(git ls-tree -r -z --name-only HEAD -- "${selected[@]}")
mkdir -p "$output"
git archive --format=tar HEAD -- "${selected[@]}" | tar -xf - -C "$output"
printf 'exported commit %s tree %s\n' \
  "$(git rev-parse --verify HEAD)" "$(git rev-parse --verify 'HEAD^{tree}')"
