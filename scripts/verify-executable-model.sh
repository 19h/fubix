#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT

verify_model() {
    model="$1"
    expected="$2"
    actual="$scratch/$(basename "$expected")"
    python3 "$root/$model" > "$actual"
    diff -u "$root/$expected" "$actual"
}

verify_model \
    formal/fubix-v10-executable-model.py \
    docs/fubix-v10-executable-model-output.txt
verify_model \
    formal/fubix_v10_false_rejection_journal_model.py \
    docs/fubix-v10-false-rejection-journal-checked-output.txt

for name in \
    protocol_v10_browser_durability_model \
    protocol_v10_delete_journal_model \
    protocol_v10_descendant_anchor \
    protocol_v10_local_writer_model \
    protocol_v10_purge_transaction_model
do
    verify_model \
        "formal/executable/$name.py" \
        "docs/security-review/model-output/$name.txt"
done

printf 'Protocol v10 executable model outputs match the checked evidence\n'
