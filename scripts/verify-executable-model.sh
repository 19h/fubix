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
    docs/security-review/model-output/fubix-v10-executable-model-output.txt
verify_model \
    formal/fubix_v10_false_rejection_journal_model.py \
    docs/security-review/model-output/fubix-v10-false-rejection-journal-checked-output.txt

for name in \
    protocol_v10_browser_durability_model \
    protocol_v10_delete_journal_model \
    protocol_v10_descendant_anchor \
    protocol_v10_local_writer_model \
    protocol_v10_purge_transaction_model \
    v10_1_collector_starvation_model \
    v10_1_retained_purge_transaction_model \
    v10_2_atomic_compaction_node_receipts_model \
    v10_1_addressed2_collector_prefix_model \
    v10_1_addressed2_collector_failure_model \
    v10_1_addressed2_collector_no_spin_model \
    v10_1_addressed2_pending_index_model \
    v10_1_addressed2_schema_upgrade_model \
    v10_1_addressed2_terminal_cleanup_coupling_model
do
    verify_model \
        "formal/executable/$name.py" \
        "docs/security-review/model-output/$name.txt"
done

verify_model \
    scripts/adversarial_tests/test_terminal_purge_decoupling.py \
    docs/security-review/model-output/terminal_purge_cleanup_isolation_adversarial_model.txt

printf 'Protocol v10 executable model outputs match the checked evidence\n'
