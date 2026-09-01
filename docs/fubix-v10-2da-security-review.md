# FUBIX Protocol v10 Post-Implementation Security Review and Corrected Source Disposition

Reviewed archive SHA-256: `dde08c6c9ae2a494ee261f89d14ad924c4da1056592327af90cfc13db8a72dbb`

## Verdict

**Reject the submitted archive unchanged for production deployment or real secrets.**

The false-acknowledgement and byte-for-byte signed-CAS replay remediation is materially present. The remaining load-bearing defect is the reconciliation boundary: when a prepared successor is followed by an already authenticated later descendant, the submitted flow can durably retain only the original expected successor before clearing the prepared journal. This permits rollback to a state older than one the client has already authenticated.

The automated source transformation could not establish a type-checked unambiguous call-site rewrite in the available environment. The corrected tree therefore contains the full executable remediation models and exact source evidence, but the core call-site change must be incorporated by the downstream reviewer before use.

## Findings

| ID | Severity | Finding | Status in corrected tree |
|---|---|---|---|
| F10.1-01 | **Critical** | Authenticated descendant can be discarded in favor of the original expected successor when finalizing a prepared mutation | Open; exact integration required |
| F10.1-02 | **High** | Native read-modify-write Shelf operations require one cross-process lock and revision fence across prepare, transmit, authenticate, anchor, and finalize | Lock primitives detected; full transaction-span validation still required |
| F10.1-03 | **High** | Delete requires its own durable exact-request journal and authenticated terminal-state/tombstone reconciliation | No recognized delete journal found by static scan |
| F10.1-04 | **High** | Browser transmission must await actual IndexedDB transaction completion while holding a cross-tab exclusive lock | No recognized Web Locks integration found by static scan |
| R10.1-01 | **High, architectural** | Clean-device recovery cannot prove latest-state freshness from one malicious service without an independent monotonic anchor | Open by design |
| R10.1-02 | **High, operational** | Local prepared-journal lifetime can exceed server idempotency retention | Requires explicit retention and ambiguous-state policy |
| R10.1-03 | **High, deployment** | An ordinary browser profile trusts the origin serving the cryptographic client | Requires separately authenticated reproducible client |

## F10.1-01 — authenticated descendant downgrade

Let `P` be the authenticated predecessor, `S` the exact expected successor recorded in the durable journal, and `D` a later state whose authorization chain contains `S`:

```text
P → S → D
```

The client may observe and authenticate `D` while reconciling the journal for `P → S`. Clearing that journal is safe only after the durable local rollback anchor records `D`, not merely `S`. Otherwise the service can later replay `S`, and the client has erased the only evidence that it already authenticated `D`.

Required invariant:

```text
ClearPreparedJournal(Q)
  ⇒ DurableCheckpoint == HighestAuthenticatedRemoteStateObserved(Q)
```

A generation comparison alone is insufficient. The persisted checkpoint must identify the exact manifest and policy/authorization commitment of the observed state.

### Correct reconciliation table

| Authenticated remote observation | Required action |
|---|---|
| Exact predecessor `P` | Replay the exact persisted signed request bytes |
| Exact successor `S` | Durably anchor `S`; then clear journal |
| Authenticated descendant `D` containing `S` | Durably anchor exact `D`; then clear journal |
| Unrelated fork | Fail closed and retain journal |
| Unavailable, corrupt, incomplete | Retain journal |
| Local anchor already equals/descends from `S`, stale journal remains | Reauthenticate remote state; anchor highest exact observation; then clear |

## Local transaction linearization

Atomic file replacement protects a single byte write. It does not serialize two complete read-modify-write transactions. The required native and browser transaction is:

```text
acquire exclusive writer lock and fencing token
→ load and authenticate current Shelf revision
→ persist exact signed request and expected successor
→ wait for durable local commit
→ transmit exact bytes
→ authenticate predecessor/successor/descendant/fork/terminal state
→ durably anchor the exact highest authenticated state
→ durably remove the journal
→ release lock
```

For native clients, the lock must be process-wide for the Shelf and use a monotonic local revision/fencing value. For browsers, `BroadcastChannel` is notification only; mutual exclusion should use the Web Locks API where available and an IndexedDB compare-and-swap/fencing record as the authoritative backstop.

## Destructive operations

Delete and purge must not inherit the Head-CAS journal accidentally. Each irreversible operation needs a typed journal whose canonical command commitment includes operation, Drop scope, current manifest, targets, finalization flag, request identity, and signature. The journal is cleared only after an authenticated terminal receipt or tombstone is durably recorded.

A rejected HTTP/application response is not proof that deletion did not occur. A successful HTTP/application response is not proof that the intended terminal state was committed. Reconciliation must inspect authenticated server state.

## Browser/WASM artifact status

- No independently inventoried WebAssembly result was available in the generated verification summary.

Any Rust-source correction affecting the WASM client requires a source rebuild and byte-level artifact update. A pre-existing checked-in WASM binary must be treated as stale until reproduced from the corrected immutable source revision.

## Source correction record

No unambiguous type-checked source substitution was recorded. See `2da-auto-patch-status.json` and the line-numbered evidence before integrating the modelled correction.

## Assumption Register

| ID | Assumption | Dependent result | Falsification probe |
|---|---|---|---|
| A10.1-01 | Persisted request bytes exactly equal transmitted bytes | Request-bound replay | Hash both byte sequences and perturb every canonical field independently |
| A10.1-02 | The durable local checkpoint records the highest authenticated observation | No descendant downgrade | Return `S`, `D`, a longer valid descendant, and an unrelated longer fork after one prepared mutation |
| A10.1-03 | Every local writer participates in the same lock/fence protocol | No stale Shelf overwrite | Interleave two processes/tabs at every transaction boundary and terminate each participant |
| A10.1-04 | IndexedDB acknowledgement means transaction `complete`, not request queued | Browser crash consistency | Abort/terminate around `put`, transaction completion, fetch, anchor, and delete |
| A10.1-05 | Delete idempotency outlives every locally retained delete journal | Deterministic destructive reconciliation | Restart before/after commit across the full retention boundary |
| A10.1-06 | An independent monotonic anchor exists whenever recovery freshness is claimed | Latest-state recovery | Replay a complete authentic historical snapshot to a clean device |
| A10.1-07 | Corrected executables are rebuilt from the exact reviewed source | Artifact correspondence | Rebuild twice from clean immutable checkouts and compare all bytes |
| A10.1-08 | The application origin is trusted in the browser profile | Key/plaintext secrecy | Serve targeted same-origin code that invokes keys or exports decrypted plaintext |

## Complexity

Let `j` be the canonical signed request size, `h` the authorization ancestry length, and `n` the number of Shelf descriptors.

```text
journal prepare/replay:  time O(j), durable space O(j)
ancestry verification:   time O(h), working space O(h) or streaming O(1) plus proof cache
whole-Shelf replacement: time O(n), temporary space O(n)
fenced descriptor merge: expected O(1) indexed lookup, O(n) serialized persistence
```

Storing only a request digest would reduce durable journal space but would make exact replay impossible; the complete canonical signed bytes are required.

## Verification boundary

Generated verification status counts:

```json
{}
```

The verification log distinguishes executed passes, failures, timeouts, and unavailable tooling. Static test-attribute counts and submitter-provided test claims are not represented as independently executed results.

## Self-red-team result

The descendant fix must survive all of these adversarial interleavings:

1. service commits `S`, collaborator advances to `D`, original response is lost;
2. service returns a false rejection after committing `S`;
3. client authenticates `D`, crashes before anchoring;
4. client anchors `D`, crashes before journal removal;
5. stale local writer attempts to restore a checkpoint older than `D`;
6. server returns a longer fork that does not contain `S`;
7. browser transaction callback fires but transaction aborts before `complete`;
8. delete commits but its response is lost or falsified.

A production disposition requires binary integration tests for every case, crash injection at every durable write, multi-process/multi-tab schedule exploration, reproducible artifact rebuilds, and independent review of the resulting diff.

## Provenance

- RFC 5869 — HKDF.
- RFC 8032 — Ed25519.
- RFC 8439 — ChaCha20-Poly1305 nonce and AEAD requirements.
- RFC 8949 — CBOR and deterministic encoding considerations.
- RFC 9162 — append-only Merkle consistency; not by itself an application-state freshness or ancestry oracle.
- RFC 9180 — HPKE.
- RFC 9458 — Oblivious HTTP and relay/gateway non-collusion assumptions.
- W3C Web Cryptography API Level 2 — browser cryptographic-key semantics.
- W3C Indexed Database API 3.0 — transaction completion/abort semantics.
- W3C Web Locks API — cross-context coordination semantics.

No external source code was incorporated by this review. Repository dependency licenses remain governed by the manifests, lockfile, SBOM, and deny policy.
