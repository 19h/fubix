#!/usr/bin/env bash
# Build the checksum-pinned official ProVerif release and compare v10 queries.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scratch="$(mktemp -d)"
cleanup() {
  rm -rf -- "$scratch"
}
trap cleanup EXIT

archive="$scratch/proverif2.05.tar.gz"
if ! curl -fsSL \
  https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz \
  -o "$archive"; then
  curl -fsSL \
    https://opam.ocaml.org/cache/sha256/48/4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4 \
    -o "$archive"
fi
printf '%s  %s\n' \
  4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4 \
  "$archive" | sha256sum -c -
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
grep '^RESULT ' "$scratch/full-output.txt" \
  | awk '!seen[$0]++' \
  > "$scratch/result-lines.txt"
diff -u "$root/docs/fubix-v10-proverif-output.txt" "$scratch/result-lines.txt"
printf 'ProVerif 2.05: all v10 authorization correspondence queries are true\n'
