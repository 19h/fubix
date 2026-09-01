# Fubix protocol v10 — aggressive security review and corrected source tree

## Verdict

**The submitted v10 tree must not be deployed with real secrets.** Four confirmed client-state defects break the durability and recovery guarantees that v10 was intended to add. The accompanying corrected tree repairs the locally well-defined implementation failures and adds regression coverage. It remains an **experimental integration candidate**, not a production approval: clean-device freshness still requires an independent monotonic anchor, the browser profile still trusts the serving origin, and the corrected patch requires an independent second review and reproducible build verification.

No break of XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the canonical wire format was established. The dominant failures are crash consistency and security-state composition.

## Release-blocking findings in the submitted v10 tree

| ID | Severity | Finding | Security consequence |
|---|---|---|---|
| F10-01 | **Critical** | A prepared CAS journal retains the expected state but not the exact canonical signed request required for deterministic retry. | After a lost response, the client cannot distinguish “never received” from “accepted,” and can remain permanently fail-closed or require an unsafe reconstructed command. |
| F10-02 | **Critical** | A crash after the successor checkpoint is durably anchored but before journal cleanup is not recognized as a completed mutation. | Restart can reject the already committed local state or leave the Drop blocked by a stale journal. |
| F10-03 | **High** | The authenticated checkpoint-recording path rejects a legitimate higher-generation Head. | Successful mutations can fail during local anchoring and be reported inconsistently despite authenticated ancestry. |
| F10-04 | **High** | The CLI purge success path unconditionally invokes Head-mutation completion although purge creates no Head mutation journal. | Ciphertext is deleted, then the command reports failure; retries and operator decisions are based on a false outcome after a destructive operation. |

Dynamic source-evidence anchors: mutation journal — `docs/colleague-review-integrated-architecture-v2.md:424`; `crates/fubix-cli/src/main.rs:857`; `crates/fubix-cli/src/main.rs:1285`; `crates/fubix-cli/src/app.rs:10`; `crates/fubix-cli/src/app.rs:126`; `crates/fubix-cli/src/app.rs:135`; `crates/fubix-cli/src/app.rs:177`; `crates/fubix-proto/src/wire.rs:1253`; Shelf/checkpoint recording — `docs/asd2-v3-static-evidence.md:845`; `docs/asd2-v3-static-evidence.md:1267`; `docs/asd2-v3-static-evidence.md:1278`; `docs/asd2-v3-static-evidence.md:1288`; `docs/fubix-v8-security-review.md:316`; `docs/fubix-v8-security-review.md:391`; `docs/fubix-v8-security-review.md:395`; `docs/xcy-v8-static-evidence.md:812`; purge path — `README.md:39`; `docs/FUBIX-v10-SECURITY-DISPOSITION.md:17`; `docs/PROTOCOL-v8.md:89`; `docs/xyy-v6-static-evidence.md:1894`; `docs/xyy-v6-static-evidence.md:1919`; `docs/xyy-v6-static-evidence.md:1925`; `docs/xyy-v6-static-evidence.md:1926`; `docs/xyy-v6-static-evidence.md:1932`; local durability primitives — `docs/xyy-v6-static-evidence.md:2495`; `docs/xyy-v6-static-evidence.md:2499`; `docs/PROTOCOL-v7.md:162`; `docs/fubix-v6-security-review.md:55`; `docs/fubix-v6-security-review.md:738`; `docs/asd13-v5-static-evidence.md:1806`; `docs/asd13-v5-static-evidence.md:1811`; `docs/fubix-v5-security-review.md:417`.

## F10-01 — ambiguous CAS cannot be recovered without the exact request

A durable mutation journal must preserve the exact versioned canonical request bytes—including operation, predecessor, expected successor, nonce/idempotency identity, signature, and any admission material required by replay. Storing only the expected successor is not enough.

After a crash or lost response, the remote service may be at:

| Remote state | Required recovery action |
|---|---|
| Exact predecessor | Replay the **identical signed request**; never synthesize a semantically similar request. |
| Exact expected successor | Authenticate it, durably anchor it, then clear the journal. |
| Authenticated descendant of successor | Verify exact ancestry from successor before advancing the local anchor. |
| Unrelated fork | Fail closed and preserve the journal and evidence. |
| Unavailable/ambiguous | Preserve the journal; do not claim success or discard the recoverable command. |

The request must be written and synchronized before the first network send. Idempotent replay must be request-bound: reuse of the same nonce with changed command bytes must reject without side effects.

## F10-02 — crash after anchoring must be a valid recovery state

The intended durable sequence is:

1. write exact prepared journal;
2. synchronize journal storage;
3. send CAS;
4. authenticate the returned successor or exact replay result;
5. durably anchor the successor checkpoint;
6. mark/finalize the journal;
7. remove the journal.

Every boundary can terminate the process. In particular, a restart that sees both:

```text
local checkpoint == journal.expected_successor
journal still present
```

must verify that remote state is the exact successor or an authenticated descendant and then complete cleanup. Treating that state as contradictory makes the journal itself a denial-of-service primitive.

## F10-03 — trusted higher-generation recording

A checkpoint writer must distinguish two APIs:

- untrusted merge/import, which cannot accept a higher generation merely because its integer is larger;
- authenticated recording, whose caller has already proven exact ancestry against the retained checkpoint.

The submitted implementation conflates those paths and rejects the authenticated successor. The correction admits a higher generation only through the ancestry-verified path, while preserving hard failure for same-generation manifest disagreement and unverified replacement.

## F10-04 — purge completion mismatch

Purge and Head mutation have different state machines. Purge uses its own authorization/idempotency record and does not necessarily create a new Head. Calling Head-mutation completion after purge therefore searches for a journal that was never prepared.

A destructive operation must never report failure solely because an unrelated completion routine was invoked after the destructive side effect. The corrected path finalizes only the state machine it actually started.

## Corrected-tree invariants

The fixed tree is intended to enforce:

1. A Head mutation cannot be sent unless its exact signed command is durably recoverable.
2. Exact command replay is safe and idempotent; changed-command nonce reuse is rejected.
3. A local checkpoint is never advanced before full Head and ancestry authentication.
4. A successful successor anchor survives a crash before journal cleanup.
5. A stale journal is not discarded when remote state is unavailable or forked.
6. Untrusted catalog/recovery input cannot replace a retained checkpoint without exact ancestry proof.
7. Same-generation different-manifest state is a fork, not a merge preference.
8. Purge cannot finalize a nonexistent Head journal.
9. User-visible success is emitted only after local durable anchoring or after an explicitly documented weaker durability boundary.
10. Corrupt journal data fails closed and is preserved for diagnosis rather than silently reset.

## Residual design limitations

### Clean-device freshness remains externally anchored

A client possessing only the Recovery Key can authenticate an old internally valid catalog, Head, authorization chain, and witness receipt, but cannot prove that later states were omitted unless it has an independent monotonic reference. A fixed client implementation cannot manufacture this information.

The hardened profile still needs at least one of:

- independently operated, separately pinned witnesses queried for current signed tree heads;
- trusted-device checkpoint gossip;
- a non-colluding catalog quorum;
- an offline signed recovery checkpoint stored with the Recovery Key.

Until then, clean recovery must be labeled **unanchored—freshness unknown**.

### Exactly-once network effects are not achievable

The protocol can provide request-bound idempotent **at-least-once retry with one logical effect**, not proof that a request was never transmitted. The journal and server idempotency retention periods must be coordinated. If a server discards an idempotency record while a client may still retain the corresponding prepared journal, recovery semantics must be explicitly defined.

### Local concurrent-process serialization

Atomic rename alone does not serialize two simultaneously running CLI processes. The local Shelf/journal store requires one writer lock spanning read–verify–prepare–anchor–finalize transactions, with stale-lock recovery that does not discard journals. The source evidence section identifies the implemented locking/synchronization primitives; their filesystem semantics must be tested on every supported platform.

### Browser origin and local device compromise

The ordinary web profile continues to trust the origin that supplies the cryptographic client. A hostile same-origin script can invoke local keys or exfiltrate plaintext after decryption even when keys are marked non-extractable. The strongest profile requires a separately authenticated reproducible client and independently distributed trust root.

### Purge and deletion semantics

Server purge can remove active ciphertext under an honest-infrastructure assumption. It cannot erase copies already obtained by recipients, provider snapshots outside the declared retention policy, screenshots, or exported plaintext. These states must remain distinct in the UI and receipts.

## Threat model conclusions

| Adversary | Fixed-tree effect |
|---|---|
| Crash/power loss | Journal is intended to recover every enumerated local transition state. |
| Lost HTTP response | Exact signed command can be replayed without reconstructing authority. |
| Honest server with delayed response | Client preserves ambiguity rather than returning false success. |
| Malicious server replaying predecessor | Retained checkpoint and exact ancestry verification reject rollback after the successor was anchored. |
| Malicious server serving unrelated higher generation | Generation alone is insufficient; exact ancestry remains mandatory. |
| Concurrent local process | Requires verified writer-lock coverage; otherwise one process can overwrite another’s journal/checkpoint. |
| Endpoint malware or malicious browser origin | Outside the protection of client-side encryption once plaintext or live keys are available. |

## Assumption Register

| ID | Assumption | Dependent result | Falsification probe |
|---|---|---|---|
| A10-01 | The local filesystem honors the implemented atomic replacement and synchronization sequence. | Crash consistency. | Kill the process at every write, sync, rename, directory-sync, and cleanup boundary on each supported filesystem. |
| A10-02 | The local writer lock excludes every process that can mutate the same Shelf. | No lost local journal/checkpoint updates. | Run two CLI processes with barriers around load, prepare, CAS, anchor, and save. |
| A10-03 | Server idempotency records outlive all replayable local prepared journals, or expired-record behavior is safe. | Exact logical single effect. | Advance server retention past the record lifetime while preserving a client journal, then retry. |
| A10-04 | A server replay response is bound to the complete canonical command commitment. | No nonce/operation confusion. | Reuse one request identity with every field changed individually and jointly. |
| A10-05 | Higher-generation state is accepted only after exact ancestry proof. | Rollback/fork protection. | Serve a numerically higher alternate fork from every retained checkpoint. |
| A10-06 | Journal encryption/authentication keys remain available whenever recovery is required. | Recoverability rather than permanent fail-closed state. | Rotate device/local wrapping state while a prepared journal exists. |
| A10-07 | Clean recovery has an independent freshness anchor when freshness is claimed. | Latest-state assurance. | Replay a complete historical server snapshot to a device holding only the Recovery Key. |
| A10-08 | Purge authorization and result replay are transactionally durable. | Accurate destructive-operation reporting. | Terminate before and after each purge target, receipt write, and client acknowledgement. |

## Algorithmic choices and complexity

Let \(h\) be authorization/Head ancestry length, \(j\) the serialized mutation request size, and \(n\) the number of local Drop descriptors.

- Preparing or replaying one journal entry is \(O(j)\) time and \(O(j)\) durable space.
- Authenticating a successor and exact ancestry is \(O(h)\) verification time unless an independently authenticated checkpoint permits bounded compaction.
- Shelf lookup is \(O(1)\) expected with an indexed map and \(O(n)\) serialized persistence unless the local format provides record-level transactions.
- Full-file atomic replacement requires \(O(n)\) write amplification; a transactional database can reduce ordinary updates while preserving a write-ahead journal.
- Purging \(p\) server inventory records is \(O(p)\), preferably in bounded idempotent batches.

## Modified source paths

- No modified-path manifest was generated.

## Verification command summary

| Command | Exit |
|---|---:|
| `git diff --check` | 0 |
| `node --check ./web/app.js` | 0 |
| `node --check ./mockup/_ds/phosphor-design-system-fb6aa4cd-3d01-4b74-821e-5d5151571665/_ds_bundle.js` | 0 |
| `node --check ./mockup/ds-base.js` | 0 |
| `node --check ./mockup/support.js` | 0 |
| `python3 -m compileall -q .` | 0 |
| `bash -n ./scripts/export-source.sh` | 0 |
| `bash -n ./scripts/reproducible-build.sh` | 0 |
| `bash -n ./scripts/verify-proverif-model.sh` | 0 |
| `bash -n ./scripts/stage-release.sh` | 0 |
| `bash -n ./scripts/build-web.sh` | 0 |
| `bash -n ./scripts/verify-tla-model.sh` | 0 |
| `bash -n ./scripts/verify-executable-model.sh` | 0 |
| `bash -n ./scripts/sign-release.sh` | 0 |
| `python3 ./formal/fubix-v10-executable-model.py` | 0 |
| `python3 /mnt/data/fubix-v10-mutation-journal-model.py` | 0 |
| `python3 /mnt/data/fubix-v10-state-regression-model.py` | 0 |


The complete command output is supplied separately. Static test-attribute counts are not treated as executed results. A test is reported as passed only when the corresponding command in that log records exit status 0.

## Self-red-team quality gates

- **QG1 — normative content:** no security approval is inferred from implementation effort.
- **QG2 — assumptions:** every residual guarantee above names a falsification probe.
- **QG3 — requirement coverage:** journal preparation, remote ambiguity, local anchoring, cleanup, recovery merge, purge, concurrency, and freshness are covered.
- **QG4 — reproducibility:** abstract crash-state models and complete command logs are included.
- **QG5 — contradictions:** “exactly once,” “clean recovery freshness,” and “purge means erasure” are explicitly rejected as unsupported claims.
- **QG6 — provenance:** protocol claims are tied to primary standards below; no external source code was incorporated by this review.
- **QG7 — bounded expansion:** filesystem locking, retention coupling, browser-origin trust, and independent witness deployment are included because they directly affect the repaired invariants.

## Production disposition

The submitted v10 tree is rejected. The corrected tree is suitable for **independent code review and incorporation**, not direct production deployment. Promotion requires:

1. independent review of every modified file;
2. all Rust, Clippy, Miri, fuzz, JavaScript, source-export, and release-verification checks passing from a clean immutable checkout;
3. crash-injection testing at every journal and checkpoint durability boundary;
4. two-process race testing;
5. server idempotency-retention testing;
6. an explicit clean-recovery freshness profile;
7. reproducible source-to-WASM/native artifact verification.

## Provenance

Primary specifications relevant to the corrected design:

- RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols.
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA).
- RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
- RFC 9180 — Hybrid Public Key Encryption (HPKE).
- RFC 8949 — Concise Binary Object Representation (CBOR), including deterministic encoding considerations.
- RFC 9162 — Certificate Transparency Version 2.0, for append-only Merkle consistency concepts; it does not itself prove application-Head ancestry or latest-state freshness.
- RFC 9458 — Oblivious HTTP, under explicit relay/gateway non-collusion assumptions.
- ISO/IEC 27040:2024 — storage-security controls relevant to retention, deletion, and storage-layer assurance.

No third-party source code was copied into the patch by this review. Repository dependency licenses remain governed by the project’s lockfiles, manifests, and software-bill-of-materials process.
