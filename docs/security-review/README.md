# Security Reviews & Model Evidence (`docs/security-review/`)

> Back to [fubix README](../../README.md).

This directory preserves historical adversarial reviews, remediation ledgers, security dispositions, and checked-in formal model outputs for protocol v10 (`v10.0`–`v10.2`).

For the current normative specification and implementation invariants, start with:
- [`docs/PROTOCOL-v10.md`](../PROTOCOL-v10.md)
- [`docs/IMPLEMENTATION.md`](../IMPLEMENTATION.md)

## Dispositions & Design Notes

| Document | Scope |
|---|---|
| [`FUBIX-v10-SECURITY-DISPOSITION.md`](FUBIX-v10-SECURITY-DISPOSITION.md) | Disposition of every v9 review finding entering protocol v10. |
| [`FUBIX-v10-POSTREVIEW-CI-CORRECTIONS.md`](FUBIX-v10-POSTREVIEW-CI-CORRECTIONS.md) | CI and post-review follow-up corrections. |
| [`FUBIX-v10.1-TRANSACTION-DISPOSITION.md`](FUBIX-v10.1-TRANSACTION-DISPOSITION.md) | Protocol v10.1 transaction-boundary review disposition. |
| [`FUBIX-v10.1-PURGE-REMEDIATION-DISPOSITION.md`](FUBIX-v10.1-PURGE-REMEDIATION-DISPOSITION.md) | Retained-Drop purge state-machine remediation disposition. |
| [`FUBIX-v10.1-ADDRESSED-SECURITY-DISPOSITION.md`](FUBIX-v10.1-ADDRESSED-SECURITY-DISPOSITION.md) | Addressed-tree follow-up disposition. |
| [`FUBIX-v10.1-ADDRESSED-2-SECURITY-DISPOSITION.md`](FUBIX-v10.1-ADDRESSED-2-SECURITY-DISPOSITION.md) | Second addressed-tree review disposition (collector prefix rotation, schema upgrade, cleanup isolation). |
| [`fubix-atomic-compaction-node-receipts.md`](fubix-atomic-compaction-node-receipts.md) | Design & evidence for atomic history compaction and signed local shard receipts (v10.2). |

## Checked-In Formal Model Outputs (`model-output/`)

[`model-output/`](model-output/) stores the verified baseline outputs diffed by:
- [`scripts/verify-executable-model.sh`](../../scripts/verify-executable-model.sh)
- [`scripts/verify-tla-model.sh`](../../scripts/verify-tla-model.sh)
- [`scripts/verify-proverif-model.sh`](../../scripts/verify-proverif-model.sh)

## Archival Review Bundles

The `fubix-archive2-*`, `fubix-latest-*`, and `fubix-terminal-cleanup-isolation.patch` files are preserved verbatim (with `-whitespace` attributes in [`.gitattributes`](../../.gitattributes)) as primary historical review artifacts and verification logs.
