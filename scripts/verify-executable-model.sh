#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
actual="$(mktemp)"
trap 'rm -f -- "$actual"' EXIT
python3 "$root/formal/fubix-v10-executable-model.py" > "$actual"
diff -u "$root/docs/fubix-v10-executable-model-output.txt" "$actual"
printf 'Protocol v10 executable model output matches the checked evidence\n'
