#!/usr/bin/env bash
# Build and stage one deterministic native/browser release tree.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 1 ]]; then
  printf 'usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi
output="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve())' "$1")"
if [[ -e "$output" ]] && [[ -n "$(find "$output" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
  printf 'refusing to overwrite non-empty release directory: %s\n' "$output" >&2
  exit 2
fi
: "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH is required}"

cd "$root"
revision="$(git rev-parse --verify HEAD)"
if [[ -n "${FUBIX_SOURCE_REVISION:-}" && "$FUBIX_SOURCE_REVISION" != "$revision" ]]; then
  printf 'FUBIX_SOURCE_REVISION does not match the checked-out commit\n' >&2
  exit 2
fi
if ! git diff --quiet --ignore-submodules -- ||
   ! git diff --cached --quiet --ignore-submodules -- ||
   [[ -n "$(git ls-files --others --exclude-standard)" ]]; then
  printf 'release staging requires a clean, committed source tree\n' >&2
  exit 2
fi
export FUBIX_SOURCE_REVISION="$revision"
export FUBIX_SOURCE_TREE
FUBIX_SOURCE_TREE="$(git rev-parse --verify 'HEAD^{tree}')"
export FUBIX_SOURCE_REPOSITORY
FUBIX_SOURCE_REPOSITORY="${FUBIX_SOURCE_REPOSITORY:-$(git config --get remote.origin.url || true)}"
if [[ -z "$FUBIX_SOURCE_REPOSITORY" ]]; then
  printf 'release staging requires FUBIX_SOURCE_REPOSITORY or an origin remote\n' >&2
  exit 2
fi
export FUBIX_BUILD_WORKFLOW_SHA256
FUBIX_BUILD_WORKFLOW_SHA256="$(sha256sum .github/workflows/security.yml | cut -d ' ' -f 1)"

mkdir -p "$output/web"
target_root="${CARGO_TARGET_DIR:-$root/target}"
export CARGO_INCREMENTAL=0
remap_flag="--remap-path-prefix=$root=/usr/src/fubix"
case "$(uname -s)" in
  Darwin) export FUBIX_REPRO_FLAGS="$remap_flag -C link-arg=-Wl,-reproducible" ;;
  *) export FUBIX_REPRO_FLAGS="$remap_flag -C link-arg=-Wl,--build-id=none" ;;
esac
export RUSTFLAGS="$FUBIX_REPRO_FLAGS"

cargo build --locked --release -p fubix-cli -p fubix-server
./scripts/verify-web-build.sh
cp web/fubix_web.wasm "$output/web/fubix_web.wasm"

cp "$target_root/release/fubix" "$output/fubix"
cp "$target_root/release/fubixd" "$output/fubixd"
if [[ "$(uname -s)" == Darwin ]]; then
  python3 scripts/normalize-macho.py "$output/fubix" "$output/fubixd"
fi
cp web/app.css web/app.js web/favicon.svg web/index.html web/storage.js "$output/web/"
cp release/security-headers.txt "$output/web/security-headers.txt"

export FUBIX_PACKAGE_VERSION
FUBIX_PACKAGE_VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
export FUBIX_RUSTC_ID
FUBIX_RUSTC_ID="$(rustc -Vv | tr '\n' ';' | sed 's/;$//')"
export FUBIX_LINKER_ID
FUBIX_LINKER_ID="$(cc --version | head -n 1)"
./scripts/write-release-manifest.py "$output"
