#!/usr/bin/env bash
# Compare two canonical locked WASM builds and the checked-in engine bytes.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != "--update" ) ]]; then
  printf 'usage: %s [--update]\n' "$0" >&2
  exit 2
fi
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
# Native macOS/Linux builds differed even with remapped visible paths. Use the same
# host, toolchain image, source path, and Cargo home on developer machines and CI.
readonly builder="rust@sha256:618466f4caae45cd6b7b6adfa98764ad462aacf67e7149c6d277c625da9f1282"
for build in first second; do
  docker run --rm --platform linux/amd64 \
    -v "$root:/usr/src/fubix:ro" -v "$scratch:/out" \
    -e "FUBIX_WEB_OUTPUT=/out/$build.wasm" \
    "$builder" bash -c '
      set -euo pipefail
      apt-get update -qq
      apt-get install -y -qq python3 >/dev/null
      rustup target add --toolchain 1.90.0 wasm32-unknown-unknown
      cd /usr/src/fubix
      CARGO_TARGET_DIR=/tmp/fubix-target CARGO_INCREMENTAL=0 \
        FUBIX_REPRO_FLAGS="" bash scripts/build-web.sh --locked
    '
done
cmp "$scratch/first.wasm" "$scratch/second.wasm"
if [[ "${1:-}" == "--update" ]]; then
  cp "$scratch/first.wasm" "$root/web/fubix_web.wasm"
fi
cmp "$scratch/first.wasm" "$root/web/fubix_web.wasm"
python3 - "$root/web/fubix_web.wasm" <<'PY'
from pathlib import Path
import hashlib
import sys

data = Path(sys.argv[1]).read_bytes()
print(f"WASM source correspondence: two fresh builds and web/fubix_web.wasm match ({len(data)} bytes)")
print(f"SHA-256: {hashlib.sha256(data).hexdigest()}")
PY
printf 'Canonical builder: linux/amd64 %s\n' "$builder"
