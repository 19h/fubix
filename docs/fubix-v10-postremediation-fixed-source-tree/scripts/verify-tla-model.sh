#!/usr/bin/env bash
# Download the pinned TLC command-line tool, verify it, and exhaust the v10 model.
set -euo pipefail

readonly version="1.8.0"
readonly expected_sha256="eabd140a70f49eb9305a3bd3f3df944eddf87e5a90d329789085f8953a80533a"
temporary="$(mktemp -d)"
trap 'rm -r "$temporary"' EXIT
jar="$temporary/tla2tools.jar"

curl -fsSL \
  "https://github.com/tlaplus/tlaplus/releases/download/v${version}/tla2tools.jar" \
  -o "$jar"
printf '%s  %s\n' "$expected_sha256" "$jar" | sha256sum --check --status
java -XX:+UseParallelGC -cp "$jar" tlc2.TLC \
  -config formal/FubixV10.cfg \
  -workers 1 \
  -cleanup \
  formal/FubixV10.tla \
  | tee "$temporary/full-output.txt"
grep -E '^(Model checking completed\. No error has been found\.|[0-9]+ states generated,|The depth of the complete state graph search is)' \
  "$temporary/full-output.txt" > "$temporary/result-lines.txt"
diff -u docs/fubix-v10-tla-model-output.txt "$temporary/result-lines.txt"
printf 'TLC 1.8.0: protocol v10 safety output matches the checked evidence\n'
