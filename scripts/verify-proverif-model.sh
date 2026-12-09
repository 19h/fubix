#!/usr/bin/env bash
# Build the checksum-pinned official ProVerif release and compare v10 queries.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
scratch="$(mktemp -d)"
cleanup() {
  rm -rf -- "$scratch"
}
trap cleanup EXIT

readonly expected_sha256="4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4"
cache_dir="${FUBIX_TOOL_CACHE:-}"
if [[ -n "$cache_dir" ]]; then
  mkdir -p "$cache_dir"
  archive="$cache_dir/proverif2.05.tar.gz"
else
  archive="$scratch/proverif2.05.tar.gz"
fi

if [[ ! -f "$archive" ]]; then
  if ! curl -fsSL \
    https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz \
    -o "$archive.tmp"; then
    curl -fsSL \
      "https://opam.ocaml.org/cache/sha256/48/${expected_sha256}" \
      -o "$archive.tmp"
  fi
  mv -f -- "$archive.tmp" "$archive"
fi

python3 - "$archive" "$expected_sha256" <<'PY'
import hashlib, pathlib, sys
actual = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()
if actual != sys.argv[2]:
    raise SystemExit(f"ProVerif checksum mismatch: expected {sys.argv[2]}, got {actual}")
PY

tar -xzf "$archive" -C "$scratch"
if command -v ocamlyacc >/dev/null && command -v ocamlc >/dev/null; then
  (
    cd "$scratch/proverif2.05"
    ./build -nointeract >/dev/null
  )
  "$scratch/proverif2.05/proverif" "$root/formal/fubix-v10-auth.pv" \
    > "$scratch/full-output.txt"
elif command -v docker >/dev/null; then
  docker run --platform linux/amd64 --rm \
    -v "$archive:/proverif2.05.tar.gz:ro" \
    -v "$root:/repo:ro" \
    ubuntu:24.04@sha256:33ceb71981b602c1a7443a53469e4dba065f7503eab3078a2d7a57a2ab987517 \
    bash -lc 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ocaml-nox gcc make >/dev/null && mkdir /work && tar -xzf /proverif2.05.tar.gz -C /work && cd /work/proverif2.05 && ./build -nointeract >/dev/null && ./proverif /repo/formal/fubix-v10-auth.pv' \
    > "$scratch/full-output.txt"
else
  printf 'ProVerif verification requires OCaml build tools or Docker\n' >&2
  exit 1
fi
grep '^RESULT ' "$scratch/full-output.txt" > "$scratch/result-lines.txt"
diff -u "$root/docs/security-review/model-output/fubix-v10-proverif-output.txt" "$scratch/result-lines.txt"
printf 'ProVerif 2.05: all v10 authorization correspondence queries are true\n'
