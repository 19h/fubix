#!/usr/bin/env bash
# Build and stage one deterministic native/browser release tree.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 1 ]]; then
  printf 'usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi
output="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).absolute())' "$1")"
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
FUBIX_BUILD_WORKFLOW_SHA256="$(python3 -c 'import hashlib, pathlib; print(hashlib.sha256(pathlib.Path(".github/workflows/security.yml").read_bytes()).hexdigest())')"

mkdir -p "$output/web"
./scripts/export-source.sh --zip "$output/web/source.zip"
target_root="${CARGO_TARGET_DIR:-$root/target}"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_INCREMENTAL=0
remap_flags="--remap-path-prefix=${root}=/usr/src/fubix --remap-path-prefix=${cargo_home}=/usr/local/cargo"
case "$(uname -s)" in
  Darwin) native_flags="${remap_flags} -C link-arg=-Wl,-reproducible" ;;
  *) native_flags="${remap_flags} -C link-arg=-Wl,--build-id=none" ;;
esac
export CFLAGS="${CFLAGS:-} -ffile-prefix-map=${root}=/usr/src/fubix -ffile-prefix-map=${cargo_home}=/usr/local/cargo"
export CXXFLAGS="${CXXFLAGS:-} -ffile-prefix-map=${root}=/usr/src/fubix -ffile-prefix-map=${cargo_home}=/usr/local/cargo"
export FUBIX_REPRO_FLAGS="$native_flags"
export RUSTFLAGS="$native_flags"

cargo build --locked --release -p fubix-cli -p fubix-server -p fubix-witness
if [[ "${FUBIX_SKIP_DOCKER_WEB_VERIFY:-0}" == "1" ]]; then
  FUBIX_REPRO_FLAGS="" \
    FUBIX_WEB_OUTPUT="$output/web/fubix_web.wasm" \
    ./scripts/build-web.sh
else
  ./scripts/verify-web-build.sh
  cp web/fubix_web.wasm "$output/web/fubix_web.wasm"
fi

cp "$target_root/release/fubix-witnessd" "$output/fubix-witnessd"
cp "$target_root/release/fubix" "$output/fubix"
cp "$target_root/release/fubixd" "$output/fubixd"
if [[ "$(uname -s)" == Darwin ]]; then
  python3 scripts/normalize-macho.py "$output/fubix-witnessd" "$output/fubix" "$output/fubixd"
fi
for asset in app.css app.js favicon.svg index.html storage.js worker.js; do
  cp "web/$asset" "$output/web/$asset"
done
cp release/security-headers.txt "$output/web/security-headers.txt"

python3 scripts/package-extensions.py "$output"

export FUBIX_PACKAGE_VERSION
FUBIX_PACKAGE_VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')"
export FUBIX_RUSTC_ID
FUBIX_RUSTC_ID="$(rustc -Vv | tr '\n' ';' | sed 's/;$//')"
export FUBIX_LINKER_ID
FUBIX_LINKER_ID="$(cc --version | head -n 1)"

if [[ -n "${GITHUB_ENV:-}" ]]; then
  {
    printf 'FUBIX_PACKAGE_VERSION=%s\n' "$FUBIX_PACKAGE_VERSION"
    printf 'FUBIX_RUSTC_ID=%s\n' "$FUBIX_RUSTC_ID"
    printf 'FUBIX_LINKER_ID=%s\n' "$FUBIX_LINKER_ID"
  } >> "$GITHUB_ENV"
fi

python3 scripts/release-sboms.py "$output"
./scripts/write-release-manifest.py "$output"
