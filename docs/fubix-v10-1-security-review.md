# FUBIX protocol v10.1 multi-batch purge security review

## Executive disposition

**Reject the submitted tree unchanged for production deployment or real secrets.**

The submitted durability remediation is materially improved. Exact signed CAS
requests are retained for byte-for-byte replay, reconciliation preserves the
exact authenticated remote observation rather than downgrading it to the
original expected successor, and the prior prepared-journal crash states are
handled more coherently.

The remaining release-blocking defect is the multi-request purge transaction:

> Target deletion can begin before one durable operation has frozen the control
> anchor and reached a resumable terminal state, while ordinary Head and policy
> mutations remain possible between batches.

The first signed purge request already commits to the complete sorted target set.
That is sufficient to identify one logical operation. It is not sufficient to
make separately authorized destructive batches linearizable.

No break of XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the deterministic
wire encoding was established in this review.

## Submitted artifact

```text
path: /mnt/data/10-1.tar.xz
bytes: 1288204
SHA-256: d3cdc1f2db31bee03cabfb4f2a2d882441d0d681221b0569ac79c0e9ffeda2ea
```

The archive passed structural extraction checks for duplicate names, absolute or
parent-traversal paths, symbolic links, hard links, device nodes, and FIFOs.

## Findings

| ID | Severity | Finding | Consequence |
|---|---|---|---|
| F10.1-01 | **High** | Multi-batch purge is not linearized before the first destructive side effect | A concurrent mutation or crash can strand a partially deleted Drop |
| F10.1-02 | **High** | Later purge chunks are coupled to mutable current authorization/state rather than one durable operation | Revocation, rotation, repair, expiry, or edit between chunks can make completion impossible after deletion has begun |
| F10.1-03 | **High** | No server-owned resumable operation is guaranteed to survive initiator loss | A client crash or abandoned session can leave an indefinite partial purge or freeze gap |
| F10.1-04 | **High/Medium** | Terminal receipts cannot be authoritative without a stable inventory and one operation cursor | Completion may be reported without proving every committed target was processed exactly once |
| F10.1-05 | **Medium** | Formal and executable models need an explicit interleaving of purge batches with every ordinary mutation class | Passing sequential models does not establish the missing transaction property |
| R10.1-01 | **Architectural** | Clean-device recovery freshness still requires an independent monotonic anchor | Authentic historical state can otherwise be replayed as current |
| R10.1-02 | **Deployment** | Ordinary browser delivery still trusts the application origin | Same-origin hostile code can invoke keys or copy plaintext |

## F10.1-01 — Partial destructive state under an honest concurrency race

Let the authenticated state before purge be `H0`, with committed purge target
set `T = [t0, …, tn]`. The client divides `T` into bounded chunks.

A valid execution is:

```text
1. authorize purge chunk 0 against H0
2. remove targets in chunk 0
3. ordinary editor advances H0 → H1
4. authorize purge chunk 1 against current state
5. reject chunk 1 because its predecessor or policy no longer matches
```

The system now contains an irreversible prefix of the requested deletion but no
terminal operation state. If removed objects are required to verify or traverse
the current revision graph, a clean client can no longer open the Drop. A retry
may also be impossible because the ordinary client must open and authenticate
that history before producing a new request.

This failure does not require a malicious server, forged signature, altered
request, or broken AEAD. It is an honest-server interleaving of two individually
valid operations.

The executable reproduction is provided in
`fubix-v10-1-purge-linearization-model.py`.

## F10.1-02 — Authorization must be linearized once

Rechecking every chunk against mutable current policy appears conservative, but
it is incorrect after destructive side effects begin. Once the complete
operation has been authenticated and durably frozen, a later continuation must
be validated against that immutable operation record.

Otherwise any of the following can strand the purge:

- Grant revocation;
- content-key rotation;
- repair or quarantine;
- expiry change;
- visibility or Head edit;
- delete initiation;
- creation of a child that changes the authoritative inventory.

The exact rule is:

```text
Authorize(BeginPurge, H0, P0, M)
    ∧ DurableFreeze(A, O, H0, P0, M)
    precedes
FirstTargetDeletion(A, O)
```

where `A` is the control anchor, `O` is the operation ID, `P0` is the predecessor
policy commitment, and `M` commits to the complete canonical request and target
set.

## F10.1-03 — Restart and initiator loss

A purge operation must be owned by durable server state, not by one client loop.
The record must contain the exact target manifest, cursor, counts, and terminal
status. Batch deletion and cursor advancement must occur in one storage
transaction.

After restart, another controller must be able to resume the exact operation.
The initiator disappearing or later losing authority must not reinterpret the
already-authorized target set or leave the Drop permanently between states.

Cancellation is safe only before the first target deletion. After that boundary,
the operation is resumable but not cancelable.

## F10.1-04 — Receipt semantics

A terminal receipt is meaningful only if it commits to:

```text
operation ID
complete begin-command commitment
target-manifest commitment
predecessor Head and policy commitments
target count
removed count
already-missing count
surviving or terminal Head commitment
terminal status
```

The server must derive each next batch from the durable target list and cursor.
Client-provided continuation batches cannot define progress. Reordered, skipped,
duplicated, appended, or substituted targets must fail without side effects.

For a purge advertised as retaining an accessible Drop, the terminal state must
also prove that the surviving Head opens without any removed object. This
usually requires an authenticated snapshot/cutover and history floor before
physical deletion.

## Required server state machine

```text
NONE
  └─ atomic validation + operation persistence + anchor freeze
       ↓
PREPARED
  └─ first atomic delete-and-cursor transaction
       ↓
DELETING
  ├─ crash/restart → resume from durable cursor
  ├─ exact continuation replay → exact stored result
  └─ final delete-and-cursor transaction
       ↓
COMPLETE
  └─ atomic receipt publication + unfreeze or tombstone
```

Every conflicting state-changing endpoint must reject while the anchor has a
non-terminal destructive operation.

## Exact operation record

```text
PurgeOperationRecord {
    protocol_version,
    operation_id,
    control_anchor,
    predecessor_manifest,
    predecessor_generation,
    predecessor_policy_commitment,
    authorizing_grant_commitment,
    canonical_begin_request,
    begin_request_commitment,
    complete_sorted_target_set,
    target_manifest_commitment,
    target_count,
    next_index,
    phase,
    removed_count,
    missing_count,
    terminal_receipt
}
```

The record is keyed by both control anchor and operation ID. Reusing an operation
ID with any changed command field must be rejected. Operation-ID equality alone
is not idempotency.

## Required mutation exclusion

The durable freeze must be checked by all of these paths:

- Head CAS;
- revision and attachment creation;
- visibility-event creation;
- Grant installation and revocation;
- policy transfer;
- expiry mutation;
- rotation;
- repair and quarantine;
- purge initiation;
- delete initiation;
- any background compaction that changes authoritative inventory.

Reads and status polling may continue. Whether ordinary content reads remain
useful after deletion begins depends on the product’s purge semantics.

## Source locations

The machine-generated evidence annex contains complete line-numbered windows.
The principal matched locations are:

| Path | Purge matches | Batch matches | Freeze/pending matches |
|---|---:|---:|---:|
| `docs/fubix-v10-2da-relevant-source-context.md` | 13, 352, 377, 383, 384, 390 | 491, 493, 519, 552, 2906, 2907 | 673, 677, 697, 701, 711, 3126 |
| `docs/s2-v9-static-evidence.md` | 73, 96, 103, 333, 394, 402 | 1177, 1229, 1233 | 62, 87, 94, 96, 103, 2243 |
| `docs/asd2-v7-static-evidence.md` | 188, 2714, 2730, 2734, 2740, 2771 | 720, 1280, 8249, 9365, 9366, 10435 | 75, 85, 169, 183, 187, 197 |
| `docs/xcy-v8-static-evidence.md` | 1553, 1620, 1672, 1677, 2123 | 2398, 2399, 2400, 2402, 2403, 2405 | 977, 982, 983, 998, 1011, 1012 |
| `docs/fubix-v10-security-review.md` | 16, 18, 66, 68, 83, 114 | 151 | — |
| `docs/fubix-v4-security-review.md` | 17, 116, 117, 131, 169, 170 | 118, 167, 184, 231, 257, 260 | — |
| `docs/fubix-v10-2da-modified-files-full.md` | 317, 338, 344, 357, 530, 573 | 574 | 308, 315, 317, 564, 573, 574 |
| `docs/PROTOCOL-v10.md` | 186, 189, 190, 193, 204, 236 | 58, 196, 201 | 193 |
| `docs/fubix-v10-2da-static-evidence.md` | 299, 320, 326, 339, 512, 555 | 556 | 290, 297, 299, 546, 555, 556 |
| `docs/fubix-v5-security-review.md` | 7, 44, 465, 466, 467, 507 | 466 | 600 |
| `docs/asd13-v5-static-evidence.md` | 1538, 1546, 1568, 1599, 1910, 1946 | 757, 760, 761, 804, 807 | — |
| `docs/PROTOCOL-v5.md` | 27, 43, 101, 103, 104, 113 | 28, 104, 111, 112, 113 | — |
| `docs/xyy-v6-static-evidence.md` | 1894, 1919, 1925, 1926, 1932, 1933 | 511, 528, 533, 538, 540, 598 | 2150, 2160 |
| `docs/IMPLEMENTATION.md` | 31, 39 | 39 | 17, 22, 29, 31, 38 |
| `docs/fubix-v4-nonce-confusion-model.py` | 11, 79, 87, 96, 97, 100 | 12, 36, 48, 106, 212 | 28, 54, 110 |
| `docs/weda-v10-postremediation-static-evidence.md` | 403, 455, 457, 1044, 2009, 2142 | 2170, 4609, 5130, 6351, 6355, 7188 | 633, 2160, 2169, 2170, 2872, 2879 |
| `docs/colleague-review-integrated-architecture-v2.md` | 131, 135, 165, 439, 1020, 1024 | 612, 1478 | — |
| `docs/fubix-v2-security-review.md` | 28, 53, 207, 262, 345, 356 | 653, 657 | 474, 766, 817 |
| `docs/fubix-v6-security-review.md` | 37, 120, 611, 653, 786, 906 | 883, 888 | 40, 201, 658, 860, 934 |
| `docs/asd2-v3-static-evidence.md` | 160, 162, 163, 574, 575, 910 | 1093, 1098, 1100, 1107, 1112, 1120 | — |
| `docs/qwe1-v10-static-evidence.md` | 10, 16, 32, 78, 100, 120 | 101, 301, 652, 653, 671, 672 | 80, 82, 86, 240, 241, 245 |
| `docs/asd3-v4-static-evidence.md` | 73, 74, 75, 76, 77, 78 | 73, 74, 75, 77, 78, 317 | — |
| `formal/fubix-v5-executable-model.py` | 2, 29, 46, 67, 68, 73 | 30, 185 | 11, 85, 95, 101, 107, 219 |
| `mockup/PasteDrop.dc.html` | 310, 311, 710, 890, 896, 905 | 53, 55, 146, 189, 263, 264 | 568 |
| `crates/fubix-client/tests/protocol.rs` | 44, 45, 343, 1427, 2422, 2434 | 2453, 2454, 2455, 2457, 2458, 2459 | 28, 383, 417, 431, 1133, 1136 |

## Remediation source status

```json
{
  "cargo_workspace_test_passed": false,
  "heuristic_production_patches_reported": [],
  "heuristic_production_files_reverted": [],
  "production_integration_status": "not shipped; reference state machine and fail-closed integration specification only",
  "reference_files": [
    "security-review/purge-linearization/Cargo.toml",
    "security-review/purge-linearization/src/lib.rs",
    "security-review/purge-linearization/README.md",
    "security-review/models/fubix-v10-1-purge-linearization-model.py",
    "security-review/models/fubix-v10-1-purge-crash-resume-model.py"
  ]
}
```

The review tree includes a dependency-free Rust reference state machine and
executable models. Any heuristic production-source edit is retained only if the
workspace Cargo test gate passed; otherwise it is reverted and identified as
reference-only. This prevents an uncompiled text transformation from being
misrepresented as a production fix.

## Verification summary

| Gate | Status | Exit | Seconds |
|---|---|---:|---:|
| archive model: purge linearization | pass | 0 | 0.598 |
| archive model: purge crash/resume | pass | 0 | 0.606 |
| git diff check | fail | 129 | 0.004 |
| git status | fail | 128 | 0.001 |
| git head | fail | 128 | 0.001 |
| python compile repository scripts | pass | 0 | 0.653 |
| JavaScript syntax | pass | 0 | 0.805 |
| shell syntax | pass | 0 | 0.579 |
| cargo fmt check | unavailable |  |  |
| cargo test workspace | unavailable |  |  |
| cargo clippy | unavailable |  |  |
| cargo rustdoc | unavailable |  |  |
| cargo audit | unavailable |  |  |
| cargo deny | unavailable |  |  |
| shellcheck | unavailable |  |  |
| TLA+ | unavailable |  |  |
| ProVerif | unavailable |  |  |
| Tamarin | unavailable |  |  |
| wasm-tools | unavailable |  |  |
| WASM inventory | pass |  |  |

The complete command output records every attempted gate. Static source counts
and submitter-provided claims are not represented as independently executed
results.

## Assumption Register

| ID | Assumption | Dependent result | Falsification probe |
|---|---|---|---|
| A10.1-01 | The begin transaction persists both operation record and freeze before deletion | No untracked partial purge | Kill the process before and after every write in the begin transaction |
| A10.1-02 | Every conflicting mutation checks the same durable freeze | Linearizability | Interleave every mutation class after each batch boundary |
| A10.1-03 | Batch deletion and cursor advancement are atomic | Exact resume | Crash after each individual object deletion and before cursor update |
| A10.1-04 | Continuation is bound to the complete canonical begin request | No target substitution | Change each field independently under the same operation ID |
| A10.1-05 | Another controller can resume without changing semantics | Initiator-loss recovery | Terminate the initiating client and revoke its Grant after begin |
| A10.1-06 | The authoritative inventory is stable while frozen | Accurate terminal receipt | Attempt child creation, expiry sweep, and compaction during purge |
| A10.1-07 | A retained Drop has a snapshot/history floor independent of removed objects | Post-purge availability | Open from a clean client after deleting every committed historical target |
| A10.1-08 | An independent monotonic anchor exists whenever clean-recovery freshness is claimed | Latest-state recovery | Replay a complete authentic historical snapshot to a clean device |
| A10.1-09 | Distributed executables derive from the exact reviewed source | Artifact correspondence | Rebuild twice from clean immutable checkouts and compare all bytes |

## Complexity

For `n` targets and batch bound `b`:

```text
operation-record storage: O(n)
per-batch transaction:    O(b)
complete deletion:        O(n)
durable cursor/counts:    O(1) beyond target inventory
```

A Merkle target commitment can reduce some request layouts, but does not remove
the need for an authoritative stable inventory or equivalent inclusion proofs
and completion accounting.

## Required tests

1. Concurrent edit between every pair of purge chunks.
2. Concurrent Grant install/revoke, rotation, expiry, repair, visibility change,
   child creation, delete, and compaction.
3. Crash before atomic begin commit.
4. Crash after every individual target removal.
5. Restart with durable cursor behind, equal to, and ahead of client claims.
6. Same operation ID with each command field modified.
7. Reordered, duplicated, skipped, appended, and substituted targets.
8. Initiator disappearance and revocation after begin.
9. Resumption by another controller.
10. Terminal receipt count and inventory reconciliation.
11. Clean-client open after a non-terminal history purge.
12. Absolute-expiry crossing while an operation is pending.
13. Fuzzing of operation records, cursors, manifests, and receipt accounting.

## Bounded scope expansion

| Impact | Opportunity or risk |
|---|---|
| High | Run deletion as a server-owned resumable job after one client-signed begin request; this removes client liveness from the destructive path |
| High | Use the same generic per-anchor destructive-operation state for purge and delete while retaining typed terminal semantics |
| Medium | Reserve controller-only recovery capacity so a delegated purge cannot make the operation impossible to complete |
| Medium | Batch internal storage work without exposing batch selection to the client |
| Low | Merkleize very large target sets if operation records become a storage bottleneck; do not do this before the simpler full-list design is verified |

## Self-red-team result

The proposed freeze creates a possible denial-of-service primitive if an
initiator can begin and abandon an operation. The correction therefore requires
either server-autonomous continuation or resumption by another controller. It
must not depend on the original Grant remaining active.

Unfreezing on timeout after deletion has begun is unsafe because it reintroduces
concurrent mutation over partial destructive state. A timed-out deleting
operation must remain resumable or transition through a controller-authorized
terminal repair, never silently return to ordinary operation.

The server can still refuse to delete or falsely claim infrastructure erasure.
The state machine provides integrity, idempotency, and honest-server crash
recovery; it does not cryptographically compel a malicious storage operator to
erase its own copies.

## Final disposition

The submitted tree should remain labelled **experimental / cryptographic
preview**. Production promotion requires:

1. one durable per-anchor destructive-operation state;
2. atomic freeze before first deletion;
3. exact, server-derived continuation batches;
4. operation-owned restart and controller resumption;
5. authoritative terminal receipts;
6. clean post-purge open semantics;
7. complete concurrency and crash-injection tests;
8. independent review of the integrated production patch;
9. reproducible binaries from an immutable reviewed revision.

## Provenance

Primary standards relevant to the review:

- RFC 5869 — HKDF.
- RFC 8032 — Ed25519.
- RFC 8439 — ChaCha20-Poly1305.
- RFC 8949 — CBOR and deterministic encoding considerations.
- RFC 9162 — append-only Merkle consistency; this does not independently prove
  application-state ancestry or latest-state freshness.
- RFC 9180 — HPKE.
- RFC 9458 — Oblivious HTTP and relay/gateway non-collusion assumptions.
- W3C Web Cryptography API Level 2.
- W3C Indexed Database API 3.0.
- W3C Web Locks API.

No third-party source code was incorporated into the production repository by
this review. The isolated reference crate is original review material and uses
only the Rust standard library. Repository dependency licensing remains governed
by the submitted manifests, lockfile, SBOM, and deny policy.
