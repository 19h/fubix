#!/usr/bin/env bash
# Download the pinned TLC command-line tool, verify it, and exhaust the v10 model.
set -euo pipefail

# v1.8.0 is a rolling prerelease tag whose asset is replaced by upstream
# builds. Pin the immutable stable release so the verified digest remains a
# reproducible supply-chain boundary.
readonly version="1.7.4"
readonly expected_sha256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
temporary="$(mktemp -d)"
trap 'rm -r "$temporary"' EXIT
jar="$temporary/tla2tools.jar"

curl -fsSL \
  "https://github.com/tlaplus/tlaplus/releases/download/v${version}/tla2tools.jar" \
  -o "$jar"
python3 - "$jar" "$expected_sha256" <<'PY'
from pathlib import Path
import hashlib
import sys

if hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2]:
    sys.exit("TLC archive checksum mismatch")
PY
java -XX:+UseParallelGC -cp "$jar" tlc2.TLC \
  -config formal/FubixV10.cfg \
  -workers 1 \
  -cleanup \
  formal/FubixV10.tla \
  | tee "$temporary/full-output.txt"
grep -E '^(Model checking completed\. No error has been found\.|[0-9]+ states generated,|The depth of the complete state graph search is)' \
  "$temporary/full-output.txt" > "$temporary/result-lines.txt"
diff -u docs/fubix-v10-tla-model-output.txt "$temporary/result-lines.txt"
printf 'TLC %s: protocol v10 safety output matches the checked evidence\n' "$version"
