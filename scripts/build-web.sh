#!/usr/bin/env bash
#
# Builds the browser engine and stages it beside the shell.
#
# `getrandom` picks its backend from a `--cfg`, not a feature, and a `RUSTFLAGS`
# already in the environment overrides anything `.cargo/config.toml` says. So the
# flags are set here explicitly, and host-specific ones (`-C target-cpu=native`
# and friends) are dropped, because they are meaningless for WebAssembly.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

target_root="${CARGO_TARGET_DIR:-$root/target}"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
output="${FUBIX_WEB_OUTPUT:-$root/web/fubix_web.wasm}"
mkdir -p "$(dirname "$output")"

# Panic locations in dependencies otherwise embed the builder's Cargo home.
# Normalize embedded source paths. The release verifier additionally fixes the
# compilation host and build paths; remapping alone is not cross-host determinism.
repro_flags="--remap-path-prefix=${root}=/usr/src/fubix --remap-path-prefix=${cargo_home}=/usr/local/cargo"
if [[ -n "${FUBIX_REPRO_FLAGS:-}" ]]; then
  repro_flags="${FUBIX_REPRO_FLAGS} ${repro_flags}"
fi
export RUSTFLAGS="${repro_flags} --cfg getrandom_backend=\"custom\""

cargo build --locked -p fubix-web --target wasm32-unknown-unknown --profile release-wasm "$@"
built="$target_root/wasm32-unknown-unknown/release-wasm/fubix_web.wasm"
cp "$built" "$output"
chmod 0644 "$output"

size=$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).stat().st_size)' "$output")
printf '%s  %s bytes\n' "$output" "$size"

# The engine must import exactly one function from its host: randomness.
# Anything else would be an undeclared capability, so the build fails closed.
python3 - "$output" <<'PY'
import sys

data = open(sys.argv[1], "rb").read()
assert data[:4] == b"\x00asm", "not a WebAssembly module"

def uleb(buffer, position):
    result = shift = 0
    while True:
        byte = buffer[position]
        position += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, position
        shift += 7

def skip_limits(buffer, position):
    flags = buffer[position]
    position += 1
    _, position = uleb(buffer, position)
    if flags & 0x01:
        _, position = uleb(buffer, position)
    return position

imports = []
position = 8
while position < len(data):
    section = data[position]
    position += 1
    size, position = uleb(data, position)
    end = position + size
    if section == 2:
        count, cursor = uleb(data, position)
        for _ in range(count):
            length, cursor = uleb(data, cursor)
            module = data[cursor : cursor + length].decode()
            cursor += length
            length, cursor = uleb(data, cursor)
            name = data[cursor : cursor + length].decode()
            cursor += length
            kind = data[cursor]
            cursor += 1
            if kind == 0:  # func: typeidx
                _, cursor = uleb(data, cursor)
            elif kind == 1:  # table: reftype + limits
                cursor += 1
                cursor = skip_limits(data, cursor)
            elif kind == 2:  # mem: limits
                cursor = skip_limits(data, cursor)
            elif kind == 3:  # global: valtype + mut
                cursor += 2
            elif kind == 4:  # tag: attribute + typeidx
                cursor += 1
                _, cursor = uleb(data, cursor)
            else:
                raise SystemExit(f"unknown WASM import kind: {kind:#x}")
            imports.append((module, name, kind))
        if cursor != end:
            raise SystemExit("WASM import section parse length mismatch")
    position = end

expected = [("fubix", "host_random", 0)]
if imports != expected:
    print(f"unexpected host imports: {imports}", file=sys.stderr)
    raise SystemExit(1)
print("host imports        fubix::host_random (func)")
PY
