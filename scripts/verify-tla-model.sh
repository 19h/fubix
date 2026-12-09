#!/usr/bin/env bash
# Download (or reuse cached) pinned TLC command-line tool, verify it, and exhaust the v10 model.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# v1.8.0 is a rolling prerelease tag whose asset is replaced by upstream
# builds. Pin the immutable stable release so the verified digest remains a
# reproducible supply-chain boundary.
readonly version="1.7.4"
readonly expected_sha256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
temporary="$(mktemp -d)"
trap 'rm -rf -- "$temporary"' EXIT

cache_dir="${FUBIX_TOOL_CACHE:-}"
if [[ -n "$cache_dir" ]]; then
  mkdir -p "$cache_dir"
  jar="$cache_dir/tla2tools-${version}.jar"
else
  jar="$temporary/tla2tools.jar"
fi

if [[ ! -f "$jar" ]]; then
  curl -fsSL \
    "https://github.com/tlaplus/tlaplus/releases/download/v${version}/tla2tools.jar" \
    -o "$jar.tmp"
  mv -f -- "$jar.tmp" "$jar"
fi

python3 - "$jar" "$expected_sha256" <<'PY'
import hashlib, pathlib, sys
actual = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()
if actual != sys.argv[2]:
    raise SystemExit(f"TLC checksum mismatch: expected {sys.argv[2]}, got {actual}")
PY

java -XX:+UseParallelGC -cp "$jar" tlc2.TLC \
  -config formal/FubixV10.cfg \
  -metadir "$temporary/states" \
  -workers 1 \
  -cleanup \
  formal/FubixV10.tla \
  | tee "$temporary/full-output.txt"
grep -E '^(Model checking completed\. No error has been found\.|[0-9]+ states generated,|The depth of the complete state graph search is)' \
  "$temporary/full-output.txt" > "$temporary/result-lines.txt"
diff -u docs/security-review/model-output/fubix-v10-tla-model-output.txt "$temporary/result-lines.txt"
printf 'TLC %s: protocol v10 safety output matches the checked evidence\n' "$version"
