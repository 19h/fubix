# Formal Models & Fuzzing (`formal/` & `fuzz/`)

> Back to [fubix README](../README.md).

`fubix` backs its Rust test suite with executable Python state-machine models, a TLA+ safety specification checked with TLC, a ProVerif symbolic authorization model, and `cargo-fuzz` targets.

> Passing bounded formal models and fuzzing is strong engineering evidence for the modeled properties, not a substitute for an independent external security audit.

## Formal Models (`formal/`)

| Path | Tool | What it checks |
|---|---|---|
| [`FubixV10.tla`](FubixV10.tla) & [`FubixV10.cfg`](FubixV10.cfg) | TLC 1.7.4 (TLA+) | Bounded safety invariants for Head transitions, lineage barriers, pending mutations, and authorization chains (12,336,121 generated / 894,648 distinct states at depth 23). |
| [`fubix-v10-auth.pv`](fubix-v10-auth.pv) & [`fubix-v10-auth-adversarial.pv`](fubix-v10-auth-adversarial.pv) | ProVerif 2.05 | Symbolic correspondence queries for scoped Grant authorization and capability-pinned root provenance. |
| [`fubix-v10-executable-model.py`](fubix-v10-executable-model.py) | Python 3 | Core protocol v10 transition, authorization, and recovery invariants. |
| [`fubix_v10_false_rejection_journal_model.py`](fubix_v10_false_rejection_journal_model.py) | Python 3 | Client journal durability under lost or falsified server rejections. |
| [`executable/`](executable/) | Python 3 | 14 targeted state-machine models covering browser IndexedDB fencing, delete journals, descendant anchors, local OS writer leases, purge transactions, collector fairness/prefix rotation/no-spin, schema upgrade, and atomic compaction with node receipts. |

Checked-in expected outputs live in [`docs/security-review/model-output/`](../docs/security-review/model-output/).

## Running the Verifiers

```sh
# Run all 16 Python executable models + adversarial terminal-cleanup model and diff against checked outputs
./scripts/verify-executable-model.sh

# Download checksum-pinned TLC 1.7.4 and verify FubixV10.tla (requires Java)
./scripts/verify-tla-model.sh

# Build checksum-pinned ProVerif 2.05 and verify fubix-v10-auth.pv (requires OCaml or Docker)
./scripts/verify-proverif-model.sh
```

Set `FUBIX_TOOL_CACHE=/path/to/cache` to reuse downloaded TLC / ProVerif archives across runs.

## Fuzzing (`fuzz/`)

`fuzz/` is a standalone `cargo-fuzz` package targeting untrusted input decoders:
- `wire_decode` — canonical CBOR wire request/response decoding and padding unframing
- `object_decode` — sealed objects, Head manifests, and authorization records
- `crypto_envelopes` — key-committing XChaCha20-Poly1305 (`UtC`) envelope parsing

```sh
cd fuzz
cargo +nightly fuzz run wire_decode -- -max_total_time=60
cargo +nightly fuzz run object_decode -- -max_total_time=60
cargo +nightly fuzz run crypto_envelopes -- -max_total_time=60
```
