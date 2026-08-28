#!/usr/bin/env bash
# Build and stage one deterministic native/browser release tree.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 1 ]]; then
  printf 'usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi
output="$(realpath -m "$1")"
if [[ -e "$output" ]] && [[ -n "$(find "$output" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
  printf 'refusing to overwrite non-empty release directory: %s\n' "$output" >&2
  exit 2
fi
: "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH is required}"
: "${FUBIX_SOURCE_REVISION:?FUBIX_SOURCE_REVISION is required}"

mkdir -p "$output/web"
target_root="${CARGO_TARGET_DIR:-$root/target}"
export CARGO_INCREMENTAL=0
remap_flag="--remap-path-prefix=$root=/usr/src/fubix"
export FUBIX_REPRO_FLAGS="$remap_flag -C link-arg=-Wl,--build-id=none"
export RUSTFLAGS="$FUBIX_REPRO_FLAGS"

cd "$root"
cargo build --locked --release -p fubix-cli -p fubix-server
FUBIX_REPRO_FLAGS="$remap_flag" \
  FUBIX_WEB_OUTPUT="$output/web/fubix_web.wasm" \
  ./scripts/build-web.sh --locked

cp "$target_root/release/fubix" "$output/fubix"
cp "$target_root/release/fubixd" "$output/fubixd"
cp web/app.css web/app.js web/favicon.svg web/index.html "$output/web/"
cp release/security-headers.txt "$output/web/security-headers.txt"

export FUBIX_PACKAGE_VERSION
FUBIX_PACKAGE_VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
export FUBIX_RUSTC_ID
FUBIX_RUSTC_ID="$(rustc -Vv | tr '\n' ';' | sed 's/;$//')"
export FUBIX_LINKER_ID
FUBIX_LINKER_ID="$(cc --version | head -n 1)"
./scripts/write-release-manifest.py "$output"
