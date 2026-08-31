#!/usr/bin/env bash
# Build the checksum-pinned official ProVerif release and compare v8 queries.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scratch="$(mktemp -d)"
cleanup() {
  rm -rf -- "$scratch"
}
trap cleanup EXIT

archive="$scratch/proverif2.05.tar.gz"
curl -fsSL \
  https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz \
  -o "$archive"
printf '%s  %s\n' \
  4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4 \
  "$archive" | sha256sum -c -
tar -xzf "$archive" -C "$scratch"
(
  cd "$scratch/proverif2.05"
  ./build -nointeract >/dev/null
)
"$scratch/proverif2.05/proverif" "$root/formal/fubix-v8-auth.pv" \
  > "$scratch/full-output.txt"
grep '^RESULT ' "$scratch/full-output.txt" \
  | awk '!seen[$0]++' \
  > "$scratch/result-lines.txt"
diff -u "$root/docs/fubix-v8-proverif-output.txt" "$scratch/result-lines.txt"
printf 'ProVerif 2.05: all v8 authorization correspondence queries are true\n'
