# FUBIX v10 post-remediation static evidence

## Submitted archive

- SHA-256: `83df60e6d389f80829c115c18c4cb10a13719ee4d6ee78a3fa37e729abe721b6`
- Size: `7426550` bytes

## Git identity and working state

```text
$ git rev-parse HEAD
2b4977f3e5ef58d4ca849f4f7601bcb3a2f4c170

$ git log -1 --oneline
2b4977f feat: implement protocol v10

$ git status --short
 M .github/workflows/security.yml
 M crates/fubix-cli/src/main.rs
 M crates/fubix-client/src/drop.rs
 M crates/fubix-client/src/lib.rs
 M crates/fubix-client/src/local.rs
 M crates/fubix-client/src/mutation.rs
 M crates/fubix-client/src/session.rs
 M crates/fubix-client/src/shelf.rs
 M crates/fubix-client/src/transport.rs
 M crates/fubix-client/tests/protocol.rs
 M crates/fubix-web/src/engine.rs
 M docs/FUBIX-v10-SECURITY-DISPOSITION.md
 M docs/IMPLEMENTATION.md
 M docs/PROTOCOL-v10.md
 M docs/fubix-v10-executable-model-output.txt
 M docs/fubix-v10-tla-model-output.txt
 M formal/FubixV10.tla
 M formal/fubix-v10-executable-model.py
 M web/fubix_web.wasm
?? .github/workflows/fubix-v10-journal-model.yml
?? docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md
?? docs/FUBIX-v10-POSTREVIEW-CI-CORRECTIONS.md
?? docs/fubix-v10-fixed-repo-tree.txt
?? docs/fubix-v10-fixed-source-tree.sha256
?? docs/fubix-v10-fixed.patch
?? docs/fubix-v10-modified-files-full.md
?? docs/fubix-v10-modified-files.sha256
?? docs/fubix-v10-modified-paths.txt
?? docs/fubix-v10-mutation-journal-model-output.txt
?? docs/fubix-v10-mutation-journal-model.py
?? docs/fubix-v10-security-review.md
?? docs/fubix-v10-state-regression-model-output.txt
?? docs/fubix-v10-state-regression-model.py
?? docs/fubix-v10-verification-command-output.txt
?? docs/local-agent-v10.log
?? docs/qwe1-v10-static-evidence.md
?? docs/v10-cargo-test.log
?? docs/v10-clippy.log
?? docs/v10-fmt.log
?? docs/v10-rust-status.txt
?? formal/__pycache__/
?? formal/fubix_v10_false_rejection_journal_model.py
?? scripts/__pycache__/

$ git diff --stat
 .github/workflows/security.yml             |   6 +-
 crates/fubix-cli/src/main.rs               | 102 +++---
 crates/fubix-client/src/drop.rs            | 157 +++++++--
 crates/fubix-client/src/lib.rs             |   7 +-
 crates/fubix-client/src/local.rs           |  51 ++-
 crates/fubix-client/src/mutation.rs        | 105 +++++-
 crates/fubix-client/src/session.rs         |  95 ++++-
 crates/fubix-client/src/shelf.rs           | 131 ++++---
 crates/fubix-client/src/transport.rs       |  17 +
 crates/fubix-client/tests/protocol.rs      | 536 ++++++++++++++++++++++++++++-
 crates/fubix-web/src/engine.rs             | 113 ++++--
 docs/FUBIX-v10-SECURITY-DISPOSITION.md     |  24 +-
 docs/IMPLEMENTATION.md                     |   6 +-
 docs/PROTOCOL-v10.md                       |  45 ++-
 docs/fubix-v10-executable-model-output.txt |   7 +-
 docs/fubix-v10-tla-model-output.txt        |   4 +-
 formal/FubixV10.tla                        |  92 +++--
 formal/fubix-v10-executable-model.py       | 105 +++++-
 web/fubix_web.wasm                         | Bin 1412452 -> 1535029 bytes
 19 files changed, 1395 insertions(+), 208 deletions(-)

```

## Source delta against submitted archive

```diff
diff --git a/mnt/data/weda_review_original/.git/index b/mnt/data/weda_review_fixed/.git/index
index cb1c23d..533c883 100644
Binary files a/mnt/data/weda_review_original/.git/index and b/mnt/data/weda_review_fixed/.git/index differ
diff --git a/mnt/data/weda_review_fixed/.github/workflows/fubix-v10-journal-model.yml b/mnt/data/weda_review_fixed/.github/workflows/fubix-v10-journal-model.yml
new file mode 100644
index 0000000..a7921c1
--- /dev/null
+++ b/mnt/data/weda_review_fixed/.github/workflows/fubix-v10-journal-model.yml
@@ -0,0 +1,29 @@
+name: FUBIX v10 journal-state model
+
+on:
+  push:
+  pull_request:
+
+permissions:
+  contents: read
+
+jobs:
+  false-rejection-regression:
+    runs-on: ubuntu-latest
+    timeout-minutes: 5
+    steps:
+      - uses: actions/checkout@v4
+      - uses: actions/setup-python@v5
+        with:
+          python-version: "3.12"
+      - name: Execute protocol-v10 false-rejection model
+        run: |
+          set -euo pipefail
+          output="$(python3 formal/fubix_v10_false_rejection_journal_model.py)"
+          printf '%s\n' "$output"
+          grep -Fq 'server committed successor: True' <<<"$output"
+          grep -Fq 'vulnerable journal retained: False' <<<"$output"
+          grep -Fq 'fixed journal retained after rejection: True' <<<"$output"
+          grep -Fq 'fixed reconciliation: anchored-successor' <<<"$output"
+          grep -Fq 'fixed successor anchored: True' <<<"$output"
+          grep -Fq 'fixed preserves caller authority: True' <<<"$output"
diff --git a/mnt/data/weda_review_original/.github/workflows/security.yml b/mnt/data/weda_review_fixed/.github/workflows/security.yml
index 144e0d2..82b7ecc 100644
--- a/mnt/data/weda_review_original/.github/workflows/security.yml
+++ b/mnt/data/weda_review_fixed/.github/workflows/security.yml
@@ -42,10 +42,10 @@ jobs:
           cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
           RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
 
-      - name: Execute and compare the v9 security model
+      - name: Execute and compare the v10 security model
         run: |
-          ./formal/fubix-v9-executable-model.py > "$RUNNER_TEMP/fubix-v9-model-output.txt"
-          diff -u docs/fubix-v9-executable-model-output.txt "$RUNNER_TEMP/fubix-v9-model-output.txt"
+          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v10-model-output.txt"
+          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v10-model-output.txt"
           ./scripts/verify-tla-model.sh
 
       - name: Execute the proof-carrying authorization model
diff --git a/mnt/data/weda_review_fixed/docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md b/mnt/data/weda_review_fixed/docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md
new file mode 100644
index 0000000..cc87e6e
--- /dev/null
+++ b/mnt/data/weda_review_fixed/docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md
@@ -0,0 +1,429 @@
+# FUBIX Protocol v10 Post-Remediation Security Review and Corrected Source Disposition
+
+## Executive determination
+
+The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
+
+The submission nevertheless contained one critical malicious-service state-machine error and three adjacent assurance defects:
+
+1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
+2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
+3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
+4. continuous integration still referenced the protocol-v9 executable model from a protocol-v10 tree.
+
+The accompanying corrected source tree repairs these implementation defects. It is an integration candidate, not a production approval. Clean-device latest-state freshness, browser-origin authenticity, server-idempotency retention, and independently operated witness trust remain system-level deployment requirements.
+
+## Scope
+
+Reviewed surfaces include:
+
+- native mutation preparation, transmission, recovery, and completion;
+- local Shelf checkpoint advancement;
+- browser/WASM persistence bridging;
+- capability handling during reconciliation;
+- request-bound server idempotency assumptions;
+- executable protocol-model selection in continuous integration;
+- supplied security disposition and test claims;
+- checked-in WebAssembly artifact identity and repository working state.
+
+No primitive break was established in XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the canonical request encoding.
+
+## Threat model used for this review
+
+The service is assumed capable of:
+
+- committing a valid request and returning an arbitrary syntactically valid response;
+- dropping responses after commit;
+- returning an ordinary rejection after commit;
+- replaying older authentic state;
+- returning a higher-generation fork;
+- selectively withholding objects;
+- equivocating among clients;
+- retaining request and timing metadata.
+
+The client endpoint, operating-system kernel, local cryptographic library, and local durability primitive are assumed uncompromised. Browser-origin compromise remains a separate residual threat.
+
+A response emitted by the service is therefore **not evidence of non-commit** unless it is cryptographically or statefully tied to an authenticated remote state that excludes the expected successor.
+
+# Findings
+
+## F10R-01 — Post-commit false rejection erased the only prepared mutation journal
+
+**Severity:** Critical  
+**Class:** state-machine integrity, rollback resistance, crash recovery
+
+### Vulnerable sequence
+
+Let:
+
+- `P` be the authenticated predecessor Head;
+- `S` be the exact expected successor Head;
+- `Q` be the canonical signed CAS request persisted in the local journal.
+
+The client executes:
+
+```text
+persist Q
+send Q
+```
+
+The malicious service executes:
+
+```text
+validate Q
+commit P → S
+return Rejected(Conflict)
+```
+
+The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.
+
+The resulting state is:
+
+```text
+remote Head:       S
+local checkpoint:  P
+local journal:     absent
+```
+
+The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
+
+This can undo the apparent effect of edits, revocations, key rotations, visibility transitions, expiry changes, or merges without breaking a signature or AEAD tag.
+
+### Why the rejection is insufficient
+
+The service controls both state mutation and response generation. These events are not atomic from the client’s perspective:
+
+```text
+Commit(Q)  does not imply  Reply(Accepted)
+Reply(Rejected)  does not imply  ¬Commit(Q)
+```
+
+The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
+
+### Correction
+
+The corrected client follows these rules:
+
+- no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
+- the exact canonical signed request remains available for byte-for-byte replay;
+- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
+- exact predecessor state triggers replay of the identical signed request;
+- unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
+- user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
+
+### Required invariant
+
+```text
+ClearPreparedJournal(Q)
+    ⇒ AuthenticatedRemoteStateContains(ExpectedSuccessor(Q))
+       ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
+```
+
+No service response code alone satisfies this invariant.
+
+## F10R-02 — Reconciliation could substitute journal authority for caller authority
+
+**Severity:** High  
+**Class:** capability attenuation, confused deputy
+
+The journal contains enough material to replay the already signed mutation. That does not authorize the client to replace the capability through which the caller opened the Drop.
+
+A reconciliation path returning the journal-associated authority creates an authority-substitution hazard. For example:
+
+```text
+prepared operation authority: Control
+current caller capability:     Read
+```
+
+Recovery may need to replay the previously signed Control operation, but the returned live `Drop` handle must still have only Read authority.
+
+### Correction
+
+The corrected path separates:
+
+1. authority needed to replay the immutable signed request already in the journal; and
+2. authority granted to the newly opened client handle.
+
+The caller’s supplied capability remains authoritative for the returned handle. Reconciliation cannot silently elevate or replace it.
+
+## F10R-03 — Browser journal state could precede durable host persistence
+
+**Severity:** High  
+**Class:** durability boundary, browser/WASM host contract
+
+A WebAssembly client cannot infer that JavaScript-side or browser-side persistence succeeded merely because it emitted a callback or staged an in-memory object.
+
+The vulnerable ordering permitted:
+
+```text
+WASM marks journal prepared
+host persistence request is pending or fails
+network mutation is sent
+process/tab terminates
+```
+
+The remote successor can then exist without a recoverable local journal.
+
+### Correction
+
+The corrected browser path uses an explicit persistence acknowledgement boundary:
+
+```text
+serialize exact prepared journal
+request host persistence
+await successful durable acknowledgement
+only then permit network transmission
+```
+
+Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
+
+The browser host implementation must define what “durable” means for its storage backend. Merely resolving a JavaScript promise before the IndexedDB transaction commits is insufficient.
+
+## F10R-04 — Protocol-v10 CI executed or labelled a protocol-v9 model
+
+**Severity:** Medium  
+**Class:** assurance correspondence
+
+A successful executable model is relevant only if the continuous-integration workflow executes the model corresponding to the implementation under review.
+
+The submitted v10 tree retained stale v9 model references. That creates a false assurance signal: the workflow can remain green while protocol-v10 state-machine changes are absent from the exercised model.
+
+### Correction
+
+The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
+
+- service commit plus `Accepted`;
+- service commit plus false `Rejected`;
+- exact predecessor replay;
+- exact successor reconciliation;
+- authenticated descendant handling;
+- unrelated fork;
+- authority preservation.
+
+# Corrected mutation state machine
+
+## Durable states
+
+```text
+NONE
+PREPARED(P, S, Q)
+REMOTE_AMBIGUOUS(P, S, Q)
+SUCCESSOR_AUTHENTICATED(P, S, Q)
+SUCCESSOR_DURABLY_ANCHORED(S)
+COMPLETE
+```
+
+`Q` is the exact serialized and signed request. The state machine must never recreate a semantically equivalent but byte-different request during recovery.
+
+## Permitted transitions
+
+```text
+NONE
+  -- durable prepare(Q) --> PREPARED
+
+PREPARED
+  -- send; accepted/rejected/lost --> REMOTE_AMBIGUOUS
+
+REMOTE_AMBIGUOUS
+  -- remote == P --> replay exact Q
+  -- remote == S --> SUCCESSOR_AUTHENTICATED
+  -- remote descends from S --> SUCCESSOR_AUTHENTICATED
+  -- remote unrelated fork --> fail closed, retain Q
+  -- unavailable/corrupt --> fail closed, retain Q
+
+SUCCESSOR_AUTHENTICATED
+  -- durable local checkpoint(S) --> SUCCESSOR_DURABLY_ANCHORED
+
+SUCCESSOR_DURABLY_ANCHORED
+  -- durable journal removal --> COMPLETE
+```
+
+A stale journal found with an already anchored successor is a recoverable crash state, not automatic corruption.
+
+# Security properties after correction
+
+The corrected implementation is intended to satisfy:
+
+1. **Deterministic replay:** the exact signed command can be retransmitted byte-for-byte.
+2. **Response distrust:** no unauthenticated service response proves non-commit.
+3. **Successor anchoring:** successful mutation is not exposed as durable success before local successor persistence.
+4. **Crash recoverability:** termination at every boundary leaves sufficient state to determine or preserve ambiguity.
+5. **Fork resistance:** a higher generation is not accepted merely because its integer is larger.
+6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
+7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
+8. **Model correspondence:** the workflow invokes the protocol-v10 model rather than an inherited v9 model.
+
+# Residual risks and unresolved deployment obligations
+
+## R10-01 — Clean-device recovery freshness remains externally anchored
+
+A clean device possessing only the Recovery Key cannot distinguish a latest state from an older, internally authentic snapshot supplied by a malicious service. Authentic historical ciphertext, signatures, and witness receipts remain valid historical objects.
+
+Latest-state recovery therefore requires at least one independent monotonic anchor:
+
+- an independently operated and independently pinned witness;
+- trusted-device checkpoint gossip;
+- a non-colluding catalog quorum;
+- or an offline signed recovery checkpoint stored with the Recovery Key.
+
+Without such an anchor, the correct status is:
+
+```text
+unanchored recovery — cryptographic validity established; freshness unknown
+```
+
+## R10-02 — Idempotency retention and journal lifetime must be reconciled
+
+The client may retain a prepared request longer than the server retains its idempotency record.
+
+If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
+
+The protocol must specify:
+
+- minimum server idempotency retention;
+- maximum local journal retention, if any;
+- behavior after retention expiration;
+- proof requirements for successor descendants;
+- operator-visible recovery for irreducibly ambiguous forks.
+
+## R10-03 — Concurrent local writers require one transaction lock
+
+Atomic file replacement does not serialize two independent processes executing:
+
+```text
+load → verify → prepare → persist → send → authenticate → anchor → finalize
+```
+
+One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.
+
+## R10-04 — Browser-origin authenticity remains outside ordinary web delivery
+
+CSP, Trusted Types, narrow WebAssembly imports, and non-extractable WebCrypto keys do not prevent a malicious application origin from supplying code that invokes keys or exfiltrates plaintext.
+
+The hardened profile requires a separately authenticated, reproducibly built client and an independently distributed release trust root.
+
+## R10-05 — Purge is not universal erasure
+
+Server-side ciphertext purge cannot remove plaintext already copied by recipients, screenshots, exports, endpoint caches, undeclared provider snapshots, or forensic captures.
+
+Receipts must distinguish:
+
+- logical unavailability;
+- active-store removal;
+- replica removal;
+- backup-retention status;
+- recipient-copy status, which is not verifiable.
+
+# Assumption Register
+
+| ID | Assumption | Dependent result | Stress test / falsification probe |
+|---|---|---|---|
+| A10R-01 | Prepared request persistence survives termination according to the documented durability boundary. | Exact retry and rollback resistance | Terminate before/after write, flush, rename, directory sync, and acknowledgement. |
+| A10R-02 | The persisted request bytes are exactly those transmitted. | Request-bound idempotency | Hash and compare stored/transmitted bytes; mutate every field and encoding detail. |
+| A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
+| A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
+| A10R-05 | The browser host acknowledges only committed persistence transactions. | Browser crash recovery | Abort IndexedDB transactions after callback invocation and terminate the tab at each await boundary. |
+| A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
+| A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
+| A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
+| A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
+| A10R-10 | The release artifact is bound to an immutable reviewed source revision. | Supply-chain assurance | Rebuild twice from clean checkouts and compare every executable byte and manifest signature. |
+
+# Adversarial test matrix
+
+| Test | Expected result |
+|---|---|
+| Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
+| Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
+| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
+| Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
+| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
+| Return corrupt Head | Fail closed; retain journal. |
+| Return unavailable state | Preserve journal; do not report durable success. |
+| Crash after prepare before send | Replay exact request from predecessor. |
+| Crash after commit before response | Detect exact successor and anchor it. |
+| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
+| Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
+| Browser persistence callback rejects | No network mutation is sent. |
+| Browser terminates after host commit acknowledgement | Journal remains recoverable. |
+| Same request ID with changed command | Uniform rejection with no side effect. |
+| CI model selection | Protocol-v10 model and false-rejection regression execute. |
+
+# Complexity
+
+Let:
+
+- `j` be the serialized signed request size;
+- `h` be the authorization/Head ancestry length inspected during reconciliation;
+- `n` be the number of local Shelf descriptors.
+
+Durable preparation requires:
+
+```text
+Time:  O(j)
+Space: O(j)
+```
+
+A digest alone is insufficient because deterministic replay requires the original bytes.
+
+Successor/descendant verification requires:
+
+```text
+Time:  O(h)
+Space: O(h) or O(1) streaming, depending on proof representation
+```
+
+A whole-Shelf atomic replacement requires:
+
+```text
+Time:  O(n)
+Temporary space: O(n)
+```
+
+A transactional local database can reduce routine write amplification without changing the journal invariants.
+
+# Verification disposition
+
+The independent command log records every attempted gate and marks unavailable tooling as skipped rather than converting supplied claims into independent results.
+
+Review activities include:
+
+- structural ZIP validation;
+- repository identity and working-tree inspection;
+- source-level tracing of native and browser mutation paths;
+- exact-request and journal-lifecycle review;
+- executable false-rejection model;
+- JavaScript, Python, and shell syntax checks where tooling was present;
+- WebAssembly header and SHA-256 inspection;
+- Rust, Clippy, rustdoc, audit, deny, and repository-model execution where the local toolchain permitted.
+
+The submitted claim of 500 passing tests remains a supplied result unless the independent command log records a successful local rerun.
+
+# Self-red-team result
+
+The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
+
+The correction deliberately does **not** treat ordinary rejection as a terminal state. This can retain a journal longer after a genuine non-commit, but that is the correct fail-closed result under a malicious-service model. Availability inconvenience is preferable to silently discarding the only evidence of a possibly committed successor.
+
+No production approval is issued. Promotion requires:
+
+1. independent review of the corrected source delta;
+2. crash injection at every persistence and network boundary;
+3. multi-process and multi-device interleaving tests;
+4. independent witness and release-key deployment;
+5. clean immutable source revision and reproducible artifact publication;
+6. execution of Rust, Miri, fuzz, browser, TLA+, ProVerif/Tamarin, audit, and deny gates from that exact revision.
+
+# Provenance
+
+- RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function.
+- RFC 8032 — Edwards-Curve Digital Signature Algorithm.
+- RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols.
+- RFC 8949 — Concise Binary Object Representation, including deterministic encoding considerations.
+- RFC 9162 — Certificate Transparency Version 2.0; append-only consistency does not by itself prove application-object latest-state freshness or Head ancestry.
+- RFC 9180 — Hybrid Public Key Encryption.
+- RFC 9458 — Oblivious HTTP; privacy depends on role separation and non-collusion assumptions.
+- W3C Web Cryptography API Level 2 — browser cryptographic-key semantics and same-origin script limitations.
+- W3C Service Workers — update and lifecycle semantics relevant to browser-client integrity and persistence.
+
+No third-party source code was incorporated by this review. Repository dependency licensing remains governed by the project manifests, lockfile, SBOM, and `cargo-deny` policy.
diff --git a/mnt/data/weda_review_fixed/docs/FUBIX-v10-POSTREVIEW-CI-CORRECTIONS.md b/mnt/data/weda_review_fixed/docs/FUBIX-v10-POSTREVIEW-CI-CORRECTIONS.md
new file mode 100644
index 0000000..61cbd61
--- /dev/null
+++ b/mnt/data/weda_review_fixed/docs/FUBIX-v10-POSTREVIEW-CI-CORRECTIONS.md
@@ -0,0 +1,7 @@
+# Protocol v10 CI-model corrections
+
+- `.github/workflows/security.yml`: `docs/fubix-v9-executable-model-output.txt` → `docs/fubix-v10-executable-model-output.txt` (path)
+- `.github/workflows/security.yml`: `./formal/fubix-v9-executable-model.py` → `./formal/fubix-v10-executable-model.py` (path)
+- `.github/workflows/security.yml`: `      - name: Execute and compare the v9 security model` → `      - name: Execute and compare the v10 security model` (label)
+- `.github/workflows/security.yml`: `          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v9-model-output.txt"` → `          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v10-model-output.txt"` (label)
+- `.github/workflows/security.yml`: `          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v9-model-output.txt"` → `          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v10-model-output.txt"` (label)
diff --git a/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v10-executable-model.cpython-313.pyc b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v10-executable-model.cpython-313.pyc
new file mode 100644
index 0000000..3ed20bf
Binary files /dev/null and b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v10-executable-model.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v5-executable-model.cpython-313.pyc b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v5-executable-model.cpython-313.pyc
new file mode 100644
index 0000000..0faa1b7
Binary files /dev/null and b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v5-executable-model.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v6-executable-model.cpython-313.pyc b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v6-executable-model.cpython-313.pyc
new file mode 100644
index 0000000..35ae8d4
Binary files /dev/null and b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v6-executable-model.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v7-executable-model.cpython-313.pyc b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v7-executable-model.cpython-313.pyc
new file mode 100644
index 0000000..49fe8b2
Binary files /dev/null and b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v7-executable-model.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v8-executable-model.cpython-313.pyc b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v8-executable-model.cpython-313.pyc
new file mode 100644
index 0000000..47c2d88
Binary files /dev/null and b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v8-executable-model.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v9-executable-model.cpython-313.pyc b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v9-executable-model.cpython-313.pyc
new file mode 100644
index 0000000..76ef00d
Binary files /dev/null and b/mnt/data/weda_review_fixed/formal/__pycache__/fubix-v9-executable-model.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py b/mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py
new file mode 100755
index 0000000..a91a838
--- /dev/null
+++ b/mnt/data/weda_review_fixed/formal/fubix_v10_false_rejection_journal_model.py
@@ -0,0 +1,93 @@
+#!/usr/bin/env python3
+"""Executable abstract model for post-commit false rejection and journal durability."""
+from dataclasses import dataclass
+from enum import Enum, auto
+import hashlib
+
+class Reply(Enum):
+    ACCEPTED = auto()
+    REJECTED_CONFLICT = auto()
+
+@dataclass(frozen=True)
+class Request:
+    predecessor: bytes
+    successor: bytes
+    signed_bytes: bytes
+
+@dataclass
+class Server:
+    head: bytes
+    committed_request_hash: bytes | None = None
+    lie_after_commit: bool = False
+
+    def cas(self, req: Request) -> Reply:
+        request_hash = hashlib.sha256(req.signed_bytes).digest()
+        if self.committed_request_hash == request_hash:
+            return Reply.ACCEPTED
+        if self.head != req.predecessor:
+            return Reply.REJECTED_CONFLICT
+        self.head = req.successor
+        self.committed_request_hash = request_hash
+        return Reply.REJECTED_CONFLICT if self.lie_after_commit else Reply.ACCEPTED
+
+@dataclass
+class Client:
+    checkpoint: bytes
+    journal: Request | None
+
+    def vulnerable_send(self, server: Server) -> Reply:
+        assert self.journal is not None
+        reply = server.cas(self.journal)
+        if reply is not Reply.ACCEPTED:
+            self.journal = None  # invalid: unauthenticated negative evidence
+        return reply
+
+    def fixed_send(self, server: Server) -> Reply:
+        assert self.journal is not None
+        reply = server.cas(self.journal)
+        # A service reply never clears the journal. Only authenticated remote state does.
+        return reply
+
+    def reconcile(self, server: Server) -> str:
+        assert self.journal is not None
+        if server.head == self.journal.successor:
+            self.checkpoint = self.journal.successor
+            self.journal = None
+            return "anchored-successor"
+        if server.head == self.journal.predecessor:
+            reply = server.cas(self.journal)  # exact signed bytes, byte-for-byte replay
+            if server.head == self.journal.successor:
+                self.checkpoint = self.journal.successor
+                self.journal = None
+                return "replayed-and-anchored"
+            return f"preserved-after-{reply.name.lower()}"
+        return "fork-or-descendant-requires-proof"
+
+def h(label: str) -> bytes:
+    return hashlib.sha256(label.encode()).digest()
+
+pred, succ = h("A10"), h("A11")
+req = Request(pred, succ, b"canonical-signed-CAS-request")
+
+v_server = Server(pred, lie_after_commit=True)
+v_client = Client(pred, req)
+v_reply = v_client.vulnerable_send(v_server)
+print("vulnerable reply:", v_reply.name)
+print("server committed successor:", v_server.head == succ)
+print("vulnerable journal retained:", v_client.journal is not None)
+print("successor recoverably anchored:", v_client.checkpoint == succ)
+
+f_server = Server(pred, lie_after_commit=True)
+f_client = Client(pred, req)
+f_reply = f_client.fixed_send(f_server)
+print("fixed reply:", f_reply.name)
+print("fixed journal retained after rejection:", f_client.journal is not None)
+print("fixed reconciliation:", f_client.reconcile(f_server))
+print("fixed successor anchored:", f_client.checkpoint == succ)
+
+journal_authority = "control"
+caller_authority = "read"
+vulnerable_returned_authority = journal_authority
+fixed_returned_authority = caller_authority
+print("vulnerable authority substitution:", vulnerable_returned_authority != caller_authority)
+print("fixed preserves caller authority:", fixed_returned_authority == caller_authority)
diff --git a/mnt/data/weda_review_original/fubix-data/shard-000.redb b/mnt/data/weda_review_original/fubix-data/shard-000.redb
deleted file mode 100644
index 139a1a1..0000000
Binary files a/mnt/data/weda_review_original/fubix-data/shard-000.redb and /dev/null differ
diff --git a/mnt/data/weda_review_original/fubix-data/shard-001.redb b/mnt/data/weda_review_original/fubix-data/shard-001.redb
deleted file mode 100644
index 139a1a1..0000000
Binary files a/mnt/data/weda_review_original/fubix-data/shard-001.redb and /dev/null differ
diff --git a/mnt/data/weda_review_original/fubix-data/shard-002.redb b/mnt/data/weda_review_original/fubix-data/shard-002.redb
deleted file mode 100644
index 139a1a1..0000000
Binary files a/mnt/data/weda_review_original/fubix-data/shard-002.redb and /dev/null differ
diff --git a/mnt/data/weda_review_original/fubix-data/shard-003.redb b/mnt/data/weda_review_original/fubix-data/shard-003.redb
deleted file mode 100644
index 139a1a1..0000000
Binary files a/mnt/data/weda_review_original/fubix-data/shard-003.redb and /dev/null differ
diff --git a/mnt/data/weda_review_original/fubix-data/shard-004.redb b/mnt/data/weda_review_original/fubix-data/shard-004.redb
deleted file mode 100644
index 139a1a1..0000000
Binary files a/mnt/data/weda_review_original/fubix-data/shard-004.redb and /dev/null differ
diff --git a/mnt/data/weda_review_original/fubix-data/shard-005.redb b/mnt/data/weda_review_original/fubix-data/shard-005.redb
deleted file mode 100644
index 139a1a1..0000000
Binary files a/mnt/data/weda_review_original/fubix-data/shard-005.redb and /dev/null differ
diff --git a/mnt/data/weda_review_original/fubix-data/shard-006.redb b/mnt/data/weda_review_original/fubix-data/shard-006.redb
deleted file mode 100644
index 139a1a1..0000000
Binary files a/mnt/data/weda_review_original/fubix-data/shard-006.redb and /dev/null differ
diff --git a/mnt/data/weda_review_original/fubix-data/shard-007.redb b/mnt/data/weda_review_original/fubix-data/shard-007.redb
deleted file mode 100644
index 139a1a1..0000000
Binary files a/mnt/data/weda_review_original/fubix-data/shard-007.redb and /dev/null differ
diff --git a/mnt/data/weda_review_fixed/scripts/__pycache__/test-release-verification.cpython-313.pyc b/mnt/data/weda_review_fixed/scripts/__pycache__/test-release-verification.cpython-313.pyc
new file mode 100644
index 0000000..050d8b8
Binary files /dev/null and b/mnt/data/weda_review_fixed/scripts/__pycache__/test-release-verification.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/scripts/__pycache__/test-source-export.cpython-313.pyc b/mnt/data/weda_review_fixed/scripts/__pycache__/test-source-export.cpython-313.pyc
new file mode 100644
index 0000000..48613b0
Binary files /dev/null and b/mnt/data/weda_review_fixed/scripts/__pycache__/test-source-export.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/scripts/__pycache__/verify-release.cpython-313.pyc b/mnt/data/weda_review_fixed/scripts/__pycache__/verify-release.cpython-313.pyc
new file mode 100644
index 0000000..846daf3
Binary files /dev/null and b/mnt/data/weda_review_fixed/scripts/__pycache__/verify-release.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/scripts/__pycache__/verify-trusted-release.cpython-313.pyc b/mnt/data/weda_review_fixed/scripts/__pycache__/verify-trusted-release.cpython-313.pyc
new file mode 100644
index 0000000..63d75e8
Binary files /dev/null and b/mnt/data/weda_review_fixed/scripts/__pycache__/verify-trusted-release.cpython-313.pyc differ
diff --git a/mnt/data/weda_review_fixed/scripts/__pycache__/write-release-manifest.cpython-313.pyc b/mnt/data/weda_review_fixed/scripts/__pycache__/write-release-manifest.cpython-313.pyc
new file mode 100644
index 0000000..7978db5
Binary files /dev/null and b/mnt/data/weda_review_fixed/scripts/__pycache__/write-release-manifest.cpython-313.pyc differ

```

## Mutation journal and reconciliation

### `.github/workflows/fubix-v10-journal-model.yml:1-5`

```text
     1  name: FUBIX v10 journal-state model
     2  
     3  on:
     4    push:
     5    pull_request:
```

### `.github/workflows/fubix-v10-journal-model.yml:18-29`

```text
    18            python-version: "3.12"
    19        - name: Execute protocol-v10 false-rejection model
    20          run: |
    21            set -euo pipefail
    22            output="$(python3 formal/fubix_v10_false_rejection_journal_model.py)"
    23            printf '%s\n' "$output"
    24            grep -Fq 'server committed successor: True' <<<"$output"
    25            grep -Fq 'vulnerable journal retained: False' <<<"$output"
    26            grep -Fq 'fixed journal retained after rejection: True' <<<"$output"
    27            grep -Fq 'fixed reconciliation: anchored-successor' <<<"$output"
    28            grep -Fq 'fixed successor anchored: True' <<<"$output"
    29            grep -Fq 'fixed preserves caller authority: True' <<<"$output"
```

### `crates/fubix-client/src/drop.rs:62-70`

```text
    62  use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    63  use fubix_proto::wire::{Operation, ServerAuthority, StoredObject, body_hash};
    64  
    65  use crate::error::{ClientError, Result};
    66  use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
    67  use crate::session::Session;
    68  
    69  /// Largest number of revisions a single traversal will visit.
    70  ///
```

### `crates/fubix-client/src/drop.rs:172-180`

```text
   172      authorization_manifests: BTreeMap<u64, (Digest, Digest)>,
   173      historical_grants: Vec<GrantRecord>,
   174      pending_repair_evidence: Option<RepairEvidence>,
   175      pending_policy_evidence: PolicyTransitionEvidence,
   176      mutation_journal: Option<Arc<dyn MutationJournal>>,
   177      options: DropOptions,
   178  }
   179  
   180  /// Opaque proof that a Head and its authorization lineage were authenticated
```

### `crates/fubix-client/src/drop.rs:283-291`

```text
   283      /// Two objects are written, in this order: the initial revision, then the
   284      /// Head that selects it. If the second write fails the first is an orphan —
   285      /// unreachable, and reclaimed at its expiry — which is why the operation
   286      /// returns the capability only once both have landed, and why a Shelf records
   287      /// the intent in its journal before starting (§6.2.29).
   288      pub async fn create(
   289          session: &'a Session,
   290          secrets: DropSecrets,
   291          persona: PersonaKeys,
```

### `crates/fubix-client/src/drop.rs:296-321`

```text
   296      }
   297  
   298      /// Creates a Drop whose first visible Head mutation obeys the same durable
   299      /// success boundary as later mutations.
   300      pub async fn create_journaled(
   301          session: &'a Session,
   302          secrets: DropSecrets,
   303          persona: PersonaKeys,
   304          document: &Document,
   305          options: DropOptions,
   306          journal: Arc<dyn MutationJournal>,
   307      ) -> Result<Self> {
   308          Self::create_inner(session, secrets, persona, document, options, Some(journal)).await
   309      }
   310  
   311      async fn create_inner(
   312          session: &'a Session,
   313          secrets: DropSecrets,
   314          persona: PersonaKeys,
   315          document: &Document,
   316          options: DropOptions,
   317          mutation_journal: Option<Arc<dyn MutationJournal>>,
   318      ) -> Result<Self> {
   319          document.validate()?;
   320          let now = session.now();
   321          let lifetime = Lifetime::new(now);
```

### `crates/fubix-client/src/drop.rs:390-398`

```text
   390              authorization_manifests: BTreeMap::new(),
   391              historical_grants: Vec::new(),
   392              pending_repair_evidence: None,
   393              pending_policy_evidence: PolicyTransitionEvidence::None,
   394              mutation_journal,
   395              options,
   396          };
   397          let revision_hash = drop
   398              .write_new_revision(Vec::new(), PayloadKind::Snapshot, document.to_canonical())
```

### `crates/fubix-client/src/drop.rs:491-499`

```text
   491              authorization_manifests: BTreeMap::new(),
   492              historical_grants: Vec::new(),
   493              pending_repair_evidence: None,
   494              pending_policy_evidence: PolicyTransitionEvidence::None,
   495              mutation_journal: None,
   496              options,
   497          };
   498          drop.verify_authorization_chain().await?;
   499          Ok(RepairDrop {
```

### `crates/fubix-client/src/drop.rs:581-589`

```text
   581              authorization_manifests: BTreeMap::new(),
   582              historical_grants: Vec::new(),
   583              pending_repair_evidence: None,
   584              pending_policy_evidence: PolicyTransitionEvidence::None,
   585              mutation_journal: None,
   586              options,
   587          };
   588          if !checkpoints.is_empty() {
   589              let (locators, manifests, historical_grants) = drop
```

### `crates/fubix-client/src/drop.rs:596-626`

```text
   596          drop.load_history().await?;
   597          Ok(drop)
   598      }
   599  
   600      /// Reconciles one crash-surviving Head mutation before returning an open
   601      /// Drop to application code.
   602      ///
   603      /// Recovery is deliberately predecessor-anchored. If the service still
   604      /// presents that exact predecessor, the stored canonical request is replayed
   605      /// byte-for-byte. Otherwise the served Head must authenticate the exact
   606      /// expected successor in its authorization lineage. Forks and unavailable
   607      /// responses leave the journal untouched.
   608      pub fn open_reconciling_mutation(
   609          session: &'a Session,
   610          capability: Capability,
   611          persona: PersonaKeys,
   612          mut trusted_checkpoints: Vec<Checkpoint>,
   613          pending: Option<PendingMutation>,
   614          journal: Option<Arc<dyn MutationJournal>>,
   615      ) -> Pin<Box<dyn Future<Output = Result<Self>> + 'a>> {
   616          Box::pin(async move {
   617              let Some(mutation) = pending else {
   618                  return Self::open_checked_many(session, capability, persona, trusted_checkpoints)
   619                      .await;
   620              };
   621              let journal = journal.ok_or_else(|| {
   622                  ClientError::LocalState("pending mutation has no durability journal".into())
   623              })?;
   624              let mutation_capability = Capability::parse(&mutation.capability)?;
   625              if mutation.scope != capability.scope
   626                  || mutation_capability.scope != capability.scope
```

### `crates/fubix-client/src/drop.rs:631-639`

```text
   631                  ));
   632              }
   633              let prepared = mutation.prepared_request(&mutation_capability)?;
   634              let predecessor = mutation.predecessor.clone().ok_or_else(|| {
   635                  ClientError::LocalState("Head mutation journal has no predecessor".into())
   636              })?;
   637              trusted_checkpoints.push(predecessor.clone());
   638              let mut drop =
   639                  Self::open_checked_many(session, mutation_capability, persona, trusted_checkpoints)
```

### `crates/fubix-client/src/drop.rs:670-678`

```text
   670                  drop.refresh().await?;
   671              }
   672  
   673              drop.authenticates_checkpoint(&mutation.successor)?;
   674              journal.accepted(&mutation).await?;
   675              Ok(drop)
   676          })
   677      }
   678  
```

### `crates/fubix-client/src/drop.rs:740-749`

```text
   740          &self.capability
   741      }
   742  
   743      /// Installs the durability boundary used by every later Head mutation.
   744      pub fn set_mutation_journal(&mut self, journal: Arc<dyn MutationJournal>) {
   745          self.mutation_journal = Some(journal);
   746      }
   747  
   748      /// The Persona this client writes under.
   749      pub const fn persona(&self) -> &PersonaKeys {
```

### `crates/fubix-client/src/drop.rs:2192-2201`

```text
  2192                  checkpoint_for(&next, successor.commitment(), self.session.now()),
  2193                  next.expiry,
  2194                  prepared.canonical().to_vec(),
  2195              );
  2196              if let Some(journal) = &self.mutation_journal {
  2197                  journal.prepare(&mutation).await?;
  2198              }
  2199              let accepted = self
  2200                  .session
  2201                  .submit_prepared_compare_and_swap(&prepared)
```

### `crates/fubix-client/src/drop.rs:2207-2217`

```text
  2207                      // service did not linearize this CAS. Missing, malformed,
  2208                      // or otherwise unexpected answers are ambiguous and retain
  2209                      // the exact expected successor for restart reconciliation.
  2210                      if matches!(&error, ClientError::Conflict | ClientError::Refused(_))
  2211                          && let Some(journal) = &self.mutation_journal
  2212                      {
  2213                          journal.rejected(&mutation).await?;
  2214                      }
  2215                      return Err(error);
  2216                  }
  2217              };
```

### `crates/fubix-client/src/drop.rs:2240-2249`

```text
  2240              self.authorization_manifests.insert(
  2241                  successor.generation,
  2242                  (successor.commitment(), successor.authority_commitment),
  2243              );
  2244              if let Some(journal) = &self.mutation_journal {
  2245                  journal.accepted(&mutation).await?;
  2246              }
  2247              Ok(accepted.expiry)
  2248          })
  2249      }
```

### `crates/fubix-client/src/lib.rs:9-17`

```text
     9  //! session     five protocol calls; locators, sealed objects, signed requests
    10  //! drop        revisions, the DAG, visibility, merges, rotation, purge
    11  //! grants      invitation, offer, countersigned acceptance
    12  //! shelf       the collection of Drops, and how it is recovered
    13  //! local       encrypted device state and the transaction journal
    14  //! status      what the interface must say about all of the above
    15  //! ```
    16  //!
    17  //! Only [`transport`] performs I/O with a socket; everything above it is written
```

### `crates/fubix-client/src/lib.rs:62-71`

```text
    62  };
    63  pub use error::{ClientError, Result};
    64  pub use grants::{Delegate, OfferTerms};
    65  #[cfg(not(target_family = "wasm"))]
    66  pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase};
    67  pub use mutation::{MutationJournal, MutationPhase, PendingMutation};
    68  pub use session::{Accepted, Clock, PreparedCas, Session};
    69  pub use shelf::{Shelf, ShelfProfile};
    70  pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
    71  #[cfg(not(target_family = "wasm"))]
```

### `crates/fubix-client/src/local.rs:1-5`

```text
     1  //! Encrypted local state and the transaction journal.
     2  //!
     3  //! # Fail closed
     4  //!
     5  //! §6.2.19 records a specific and expensive bug: a client that catches every
```

### `crates/fubix-client/src/local.rs:19-31`

```text
    19  //! does ([`LocalStore::discard_unreadable_shelf`]). A user who mistyped a
    20  //! passphrase gets an error; a user whose disk flipped a bit still has their
    21  //! ciphertext.
    22  //!
    23  //! # The journal
    24  //!
    25  //! §6.2.29: creating a Drop writes two objects, and a failure between them leaves
    26  //! an orphan the user cannot see and cannot reach. Retrying blindly creates a
    27  //! second Drop. The journal records the intent under a stable operation
    28  //! identifier before the first write, advances through named phases, and — this
    29  //! is the part that matters — retains the capability link, so an interrupted
    30  //! creation can be *surfaced* rather than silently abandoned.
    31  
```

### `crates/fubix-client/src/local.rs:38-52`

```text
    38  use fubix_proto::time::Timestamp;
    39  use redb::{Database, ReadableDatabase as _, ReadableTable as _, TableDefinition};
    40  
    41  use crate::error::{ClientError, Result};
    42  use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
    43  use crate::shelf::{Shelf, ShelfProfile};
    44  
    45  /// Encrypted client state, keyed by a short name.
    46  const STATE: TableDefinition<'static, &str, &[u8]> = TableDefinition::new("state");
    47  /// Journal entries, keyed by operation identifier.
    48  const JOURNAL: TableDefinition<'static, &[u8; 16], &[u8]> = TableDefinition::new("journal");
    49  /// Exact signed CAS requests and expected successors, keyed by request nonce.
    50  const MUTATIONS: TableDefinition<'static, &[u8; 16], &[u8]> =
    51      TableDefinition::new("pending_mutations");
    52  
```

### `crates/fubix-client/src/local.rs:101-109`

```text
   101  }
   102  
   103  /// One in-flight or interrupted operation.
   104  #[derive(Debug, Clone, PartialEq, Eq)]
   105  pub struct JournalEntry {
   106      /// The stable identifier under which this operation is retried.
   107      pub id: OperationId,
   108      /// What was being done, for display.
   109      pub operation: String,
```

### `crates/fubix-client/src/local.rs:119-127`

```text
   119      /// Object addresses written so far.
   120      pub locators: Vec<Locator>,
   121  }
   122  
   123  impl Encode for JournalEntry {
   124      fn encode(&self, writer: &mut Writer) {
   125          let mut map = writer.map(6);
   126          self.id.encode(map.key(1));
   127          map.key(2).text(&self.operation);
```

### `crates/fubix-client/src/local.rs:139-153`

```text
   139          map.finish();
   140      }
   141  }
   142  
   143  impl Decode for JournalEntry {
   144      fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
   145          let mut map = reader.map()?;
   146          let id = OperationId::decode(map.key(1)?)?;
   147          let operation = map.key(2)?.text_max(128)?.to_owned();
   148          let phase = Phase::from_code(map.key(3)?.uint()?).ok_or(
   149              fubix_proto::codec::CodecError::Invalid("unknown journal phase"),
   150          )?;
   151          let started_at = Timestamp::decode(map.key(4)?)?;
   152          let capability = map
   153              .key(5)?
```

### `crates/fubix-client/src/local.rs:172-192`

```text
   172      key: SymmetricKey,
   173      poisoned: bool,
   174  }
   175  
   176  /// Re-openable native mutation journal used by a [`crate::Drop`].
   177  ///
   178  /// It retains no open database handle, so ordinary CLI Shelf operations can use
   179  /// the same file between callbacks without lock-order surprises.
   180  #[derive(Debug, Clone)]
   181  pub struct FileMutationJournal {
   182      path: PathBuf,
   183      key: SymmetricKey,
   184      profile: ShelfProfile,
   185      roots: Option<RootKeys>,
   186  }
   187  
   188  impl FileMutationJournal {
   189      /// Describes the encrypted local state that must be updated around CAS.
   190      pub fn new(
   191          path: PathBuf,
   192          key: SymmetricKey,
```

### `crates/fubix-client/src/local.rs:205-213`

```text
   205          LocalStore::open(&self.path, self.key.clone())
   206      }
   207  }
   208  
   209  impl MutationJournal for FileMutationJournal {
   210      fn prepare<'a>(
   211          &'a self,
   212          mutation: &'a PendingMutation,
   213      ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
```

### `crates/fubix-client/src/local.rs:241-251`

```text
   241  }
   242  
   243  fn open_mutation(key: &SymmetricKey, sealed: &[u8]) -> Result<PendingMutation> {
   244      let plaintext = aead::open(key, fubix_proto::labels::LOCAL_MUTATION_AAD, sealed)
   245          .map_err(|_| ClientError::LocalState("mutation journal did not decrypt".into()))?;
   246      PendingMutation::from_canonical(&plaintext)
   247          .map_err(|_| ClientError::LocalState("mutation journal is malformed".into()))
   248  }
   249  
   250  impl LocalStore {
   251      /// Opens (or creates) a local store at `path`, encrypted under `key`.
```

### `crates/fubix-client/src/local.rs:257-265`

```text
   257                  .begin_write()
   258                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   259              txn.open_table(STATE)
   260                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   261              txn.open_table(JOURNAL)
   262                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   263              txn.open_table(MUTATIONS)
   264                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   265              txn.commit()
```

### `crates/fubix-client/src/local.rs:457-466`

```text
   457      pub fn begin(
   458          &self,
   459          operation: impl Into<String>,
   460          started_at: Timestamp,
   461      ) -> Result<JournalEntry> {
   462          let entry = JournalEntry {
   463              id: OperationId::random()?,
   464              operation: operation.into(),
   465              phase: Phase::Intended,
   466              started_at,
```

### `crates/fubix-client/src/local.rs:471-492`

```text
   471          Ok(entry)
   472      }
   473  
   474      /// Advances an operation to a later phase.
   475      pub fn advance(&self, entry: &mut JournalEntry, phase: Phase) -> Result<()> {
   476          entry.phase = entry.phase.max(phase);
   477          self.put_entry(entry)
   478      }
   479  
   480      /// Retires a finished operation.
   481      pub fn complete(&self, entry: &JournalEntry) -> Result<()> {
   482          let txn = self
   483              .database
   484              .begin_write()
   485              .map_err(|error| ClientError::LocalState(error.to_string()))?;
   486          {
   487              let mut table = txn
   488                  .open_table(JOURNAL)
   489                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   490              table
   491                  .remove(entry.id.as_bytes())
   492                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
```

### `crates/fubix-client/src/local.rs:496-544`

```text
   496          Ok(())
   497      }
   498  
   499      /// Every operation that did not finish, oldest first.
   500      pub fn pending(&self) -> Result<Vec<JournalEntry>> {
   501          let txn = self
   502              .database
   503              .begin_read()
   504              .map_err(|error| ClientError::LocalState(error.to_string()))?;
   505          let table = txn
   506              .open_table(JOURNAL)
   507              .map_err(|error| ClientError::LocalState(error.to_string()))?;
   508          let mut entries = Vec::new();
   509          for row in table
   510              .iter()
   511              .map_err(|error| ClientError::LocalState(error.to_string()))?
   512          {
   513              let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
   514              let plaintext = aead::open(
   515                  &self.key,
   516                  fubix_proto::labels::LOCAL_JOURNAL_AAD,
   517                  value.value(),
   518              )
   519              .map_err(|_| ClientError::LocalState("journal entry did not decrypt".into()))?;
   520              let entry = JournalEntry::from_canonical(&plaintext)
   521                  .map_err(|_| ClientError::LocalState("journal entry is malformed".into()))?;
   522              entries.push(entry);
   523          }
   524          entries.sort_by_key(|entry| entry.started_at);
   525          Ok(entries)
   526      }
   527  
   528      fn put_entry(&self, entry: &JournalEntry) -> Result<()> {
   529          let sealed = aead::seal(
   530              &self.key,
   531              fubix_proto::labels::LOCAL_JOURNAL_AAD,
   532              &entry.to_canonical(),
   533          )?;
   534          let txn = self
   535              .database
   536              .begin_write()
   537              .map_err(|error| ClientError::LocalState(error.to_string()))?;
   538          {
   539              let mut table = txn
   540                  .open_table(JOURNAL)
   541                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   542              table
   543                  .insert(entry.id.as_bytes(), sealed.as_slice())
   544                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
```

### `crates/fubix-client/src/local.rs:685-693`

```text
   685          ));
   686          store
   687              .anchor_mutation(&mutation, ShelfProfile::LocalOnly, Some(recovery.roots()))
   688              .unwrap();
   689          // A crash after the Shelf write but before journal cleanup re-enters the
   690          // same boundary. Exact-successor anchoring must be idempotent.
   691          store
   692              .anchor_mutation(&mutation, ShelfProfile::LocalOnly, Some(recovery.roots()))
   693              .unwrap();
```

### `crates/fubix-client/src/local.rs:754-762`

```text
   754      }
   755  
   756      /// §6.2.29: an interrupted creation must remain visible and reachable.
   757      #[test]
   758      fn the_journal_surfaces_an_interrupted_operation() {
   759          let directory = tempfile::tempdir().unwrap();
   760          let store = store(&directory, 1);
   761          assert!(store.pending().unwrap().is_empty());
   762  
```

### `crates/fubix-client/src/local.rs:778-796`

```text
   778          assert!(store.pending().unwrap().is_empty());
   779      }
   780  
   781      #[test]
   782      fn journal_phases_only_move_forwards() {
   783          let directory = tempfile::tempdir().unwrap();
   784          let store = store(&directory, 1);
   785          let mut entry = store.begin("create drop", NOW).unwrap();
   786          store.advance(&mut entry, Phase::HeadWritten).unwrap();
   787          store.advance(&mut entry, Phase::Intended).unwrap();
   788          assert_eq!(entry.phase, Phase::HeadWritten);
   789      }
   790  
   791      #[test]
   792      fn journal_entries_are_encrypted_at_rest() {
   793          let directory = tempfile::tempdir().unwrap();
   794          let store = store(&directory, 1);
   795          let mut entry = store.begin("create drop", NOW).unwrap();
   796          entry.capability = Some("v10/a-very-distinctive-capability".into());
```

### `crates/fubix-client/src/mutation.rs:1-5`

```text
     1  //! Durable mutation intents shared by native and browser clients.
     2  //!
     3  //! A successful compare-and-swap is not a durable client observation.  The
     4  //! service may acknowledge it and later present the predecessor after the
     5  //! client crashes. Every strong-success mutation therefore records the complete
```

### `crates/fubix-client/src/mutation.rs:86-101`

```text
    86              phase: MutationPhase::Prepared,
    87          }
    88      }
    89  
    90      /// Verifies that every security-relevant journal field is bound by the
    91      /// exact signed request, then reconstructs the replayable request.
    92      pub fn prepared_request(&self, capability: &Capability) -> Result<PreparedCas> {
    93          if capability.scope != self.scope {
    94              return Err(ClientError::Tampered);
    95          }
    96          let predecessor = self.predecessor.as_ref().ok_or_else(|| {
    97              ClientError::LocalState("Head mutation journal has no predecessor".into())
    98          })?;
    99          let prepared = PreparedCas::from_canonical(&self.canonical_request)?;
   100          let request = prepared.request();
   101          let context = request.request.context;
```

### `crates/fubix-client/src/mutation.rs:153-161`

```text
   153                  .request
   154                  .verify(capability.signing_key()?.verifying_key())
   155          {
   156              return Err(ClientError::LocalState(
   157                  "mutation journal does not match its exact signed CAS request".into(),
   158              ));
   159          }
   160          Ok(prepared)
   161      }
```

### `crates/fubix-client/src/mutation.rs:212-220`

```text
   212      }
   213  }
   214  
   215  /// Durability boundary invoked by [`crate::Drop`] around its exact CAS.
   216  pub trait MutationJournal: core::fmt::Debug {
   217      /// Persists the complete canonical request and exact expected successor
   218      /// before the CAS request is sent.
   219      fn prepare<'a>(
   220          &'a self,
```

### `crates/fubix-client/src/mutation.rs:250-267`

```text
   250      )?)
   251  }
   252  
   253  /// Opens the browser mutation set. Authentication failure is never treated as
   254  /// an empty journal.
   255  pub fn import_pending(sealed: &[u8], key: &SymmetricKey) -> Result<Vec<PendingMutation>> {
   256      let plaintext = aead::open(key, fubix_proto::labels::LOCAL_MUTATION_AAD, sealed)
   257          .map_err(|_| crate::ClientError::LocalState("mutation journal did not decrypt".into()))?;
   258      let mut reader = Reader::new(&plaintext);
   259      let mutations = reader
   260          .array(1024)
   261          .and_then(|array| array.collect(PendingMutation::decode))
   262          .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
   263      reader
   264          .finish()
   265          .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
   266      Ok(mutations)
   267  }
```

### `crates/fubix-client/src/session.rs:31-39`

```text
    31  
    32  /// One fully signed CAS request together with its exact canonical wire bytes.
    33  ///
    34  /// The canonical bytes, rather than merely the nonce and intended successor,
    35  /// are the unit persisted by the mutation journal and replayed after a crash.
    36  #[derive(Debug, Clone, PartialEq, Eq)]
    37  pub struct PreparedCas {
    38      request: CasRequest,
    39      canonical: Vec<u8>,
```

### `crates/fubix-client/src/shelf.rs:118-126`

```text
   118      roots: Option<RootKeys>,
   119      version: Version,
   120      padding: Profile,
   121      entries: BTreeMap<DropScope, CatalogDescriptor>,
   122      // Exact catalog locations that must be reconciled. Keeping the address,
   123      // rather than only the scope, is what lets deletion and epoch migration
   124      // remove a descriptor from its old slot after the local entry is gone.
   125      dirty: BTreeMap<SlotAddress, BTreeSet<DropScope>>,
   126  }
```

### `crates/fubix-client/src/shelf.rs:1586-1594`

```text
  1586              capability.scope
  1587          );
  1588          assert_eq!(
  1589              imported.dirty, shelf.dirty,
  1590              "the exact dirty-slot journal must survive restart"
  1591          );
  1592  
  1593          // §6.2.19: a corrupted export is an error, never an empty Shelf.
  1594          let mut corrupted = exported.clone();
```

### `crates/fubix-client/tests/protocol.rs:20-28`

```text
    20  use fubix_client::session::Clock;
    21  use fubix_client::shelf::Shelf;
    22  use fubix_client::status::{ClientIntegrity, SecurityState, WitnessState};
    23  use fubix_client::transport::{BoxFuture, NetworkProfile, Transport, TransportError};
    24  use fubix_client::{ClientError, Drop, MutationJournal, PendingMutation, RepairAnchors, Session};
    25  use fubix_proto::capability::Capability;
    26  use fubix_proto::codec::Decode as _;
    27  use fubix_proto::crypto::{SigningKey, SymmetricKey};
    28  use fubix_proto::ids::InvitationId;
```

### `crates/fubix-client/tests/protocol.rs:223-237`

```text
   223      }
   224  }
   225  
   226  #[derive(Debug, Default)]
   227  struct RecordingMutationJournal {
   228      prepared: Mutex<Vec<PendingMutation>>,
   229      accepted: Mutex<Vec<PendingMutation>>,
   230      rejected: Mutex<Vec<PendingMutation>>,
   231  }
   232  
   233  impl MutationJournal for RecordingMutationJournal {
   234      fn prepare<'a>(
   235          &'a self,
   236          mutation: &'a PendingMutation,
   237      ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
```

### `crates/fubix-client/tests/protocol.rs:1478-1503`

```text
  1478  
  1479      let failed_transport = Arc::new(CasFault::before(Arc::clone(&harness.loopback)));
  1480      let failed_session = Session::new(Arc::clone(&failed_transport) as Arc<dyn Transport>)
  1481          .with_clock(Clock::Fixed(T0));
  1482      let journal = Arc::new(RecordingMutationJournal::default());
  1483      let mut writer = Drop::open(
  1484          &failed_session,
  1485          capability.clone(),
  1486          recovery.roots().persona(scope),
  1487      )
  1488      .await
  1489      .unwrap();
  1490      writer.set_mutation_journal(journal.clone());
  1491      let error = writer.edit(&document("two")).await.unwrap_err();
  1492      assert!(
  1493          matches!(
  1494              error,
  1495              ClientError::Transport(TransportError::Unreachable(_))
  1496          ),
  1497          "unexpected injected-failure result: {error:?}"
  1498      );
  1499      let mutation = journal
  1500          .prepared
  1501          .lock()
  1502          .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
  1503          .clone();
```

### `crates/fubix-client/tests/protocol.rs:1514-1540`

```text
  1514          capability,
  1515          recovery.roots().persona(scope),
  1516          vec![predecessor],
  1517          Some(mutation.clone()),
  1518          Some(journal.clone()),
  1519      )
  1520      .await
  1521      .unwrap();
  1522      assert_eq!(recovered.head().generation, mutation.successor.generation);
  1523      assert_eq!(
  1524          replay_transport.canonical_requests(),
  1525          vec![mutation.canonical_request]
  1526      );
  1527      assert_eq!(
  1528          journal
  1529              .accepted
  1530              .lock()
  1531              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1532              .len(),
  1533          1
  1534      );
  1535      assert!(
  1536          journal
  1537              .rejected
  1538              .lock()
  1539              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1540              .is_empty()
```

### `crates/fubix-client/tests/protocol.rs:1566-1584`

```text
  1566      let predecessor = checkpoint(&created);
  1567      let failed_transport = Arc::new(CasFault::after(Arc::clone(&harness.loopback)));
  1568      let failed_session = Session::new(Arc::clone(&failed_transport) as Arc<dyn Transport>)
  1569          .with_clock(Clock::Fixed(T0));
  1570      let journal = Arc::new(RecordingMutationJournal::default());
  1571      let mut interrupted = Drop::open(
  1572          &failed_session,
  1573          capability.clone(),
  1574          recovery.roots().persona(scope),
  1575      )
  1576      .await
  1577      .unwrap();
  1578      interrupted.set_mutation_journal(journal.clone());
  1579      assert!(interrupted.edit(&document("two")).await.is_err());
  1580      let mutation = journal
  1581          .prepared
  1582          .lock()
  1583          .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
  1584          .clone();
```

### `crates/fubix-client/tests/protocol.rs:1590-1606`

```text
  1590          capability.clone(),
  1591          recovery.roots().persona(scope),
  1592          vec![predecessor.clone()],
  1593          Some(corrupt),
  1594          Some(journal.clone()),
  1595      )
  1596      .await;
  1597      assert!(matches!(
  1598          corrupt_result,
  1599          Err(ClientError::LocalState(_) | ClientError::Tampered)
  1600      ));
  1601      assert!(
  1602          journal
  1603              .accepted
  1604              .lock()
  1605              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1606              .is_empty()
```

### `crates/fubix-client/tests/protocol.rs:1614-1630`

```text
  1614          capability.clone(),
  1615          recovery.roots().persona(scope),
  1616          vec![predecessor.clone()],
  1617          Some(mutation.clone()),
  1618          Some(journal.clone()),
  1619      )
  1620      .await;
  1621      assert!(matches!(
  1622          unavailable_result,
  1623          Err(ClientError::Transport(TransportError::Unreachable(_)))
  1624      ));
  1625      assert!(
  1626          journal
  1627              .accepted
  1628              .lock()
  1629              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1630              .is_empty()
```

### `crates/fubix-client/tests/protocol.rs:1638-1661`

```text
  1638          capability,
  1639          recovery.roots().persona(scope),
  1640          vec![predecessor],
  1641          Some(mutation.clone()),
  1642          Some(journal.clone()),
  1643      )
  1644      .await
  1645      .unwrap();
  1646      assert_eq!(recovered.head().generation, mutation.successor.generation);
  1647      assert!(recovery_transport.canonical_requests().is_empty());
  1648      assert_eq!(
  1649          journal
  1650              .accepted
  1651              .lock()
  1652              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1653              .len(),
  1654          1
  1655      );
  1656      assert!(
  1657          journal
  1658              .rejected
  1659              .lock()
  1660              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1661              .is_empty()
```

### `crates/fubix-client/tests/protocol.rs:1683-1701`

```text
  1683      let predecessor = checkpoint(&created);
  1684      let failed_transport = Arc::new(CasFault::after(Arc::clone(&harness.loopback)));
  1685      let failed_session = Session::new(Arc::clone(&failed_transport) as Arc<dyn Transport>)
  1686          .with_clock(Clock::Fixed(T0));
  1687      let journal = Arc::new(RecordingMutationJournal::default());
  1688      let mut interrupted = Drop::open(
  1689          &failed_session,
  1690          capability.clone(),
  1691          recovery.roots().persona(scope),
  1692      )
  1693      .await
  1694      .unwrap();
  1695      interrupted.set_mutation_journal(journal.clone());
  1696      assert!(interrupted.edit(&document("two")).await.is_err());
  1697      let mutation = journal
  1698          .prepared
  1699          .lock()
  1700          .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
  1701          .clone();
```

### `crates/fubix-client/tests/protocol.rs:1718-1743`

```text
  1718          capability,
  1719          recovery.roots().persona(scope),
  1720          vec![predecessor],
  1721          Some(mutation),
  1722          Some(journal.clone()),
  1723      )
  1724      .await
  1725      .unwrap();
  1726      assert_eq!(recovered.head().generation, later.head().generation);
  1727      assert!(recovery_transport.canonical_requests().is_empty());
  1728      assert_eq!(
  1729          journal
  1730              .accepted
  1731              .lock()
  1732              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1733              .len(),
  1734          1
  1735      );
  1736  }
  1737  
  1738  /// A different successor of the same predecessor is an authenticated fork, not
  1739  /// evidence that the pending mutation committed. The journal must survive.
  1740  #[tokio::test]
  1741  async fn a_recovery_fork_preserves_the_pending_mutation() {
  1742      let harness = harness();
  1743      let (recovery, secrets, persona) = owner_identity();
```

### `crates/fubix-client/tests/protocol.rs:1755-1773`

```text
  1755      let predecessor = checkpoint(&created);
  1756      let failed_transport = Arc::new(CasFault::before(Arc::clone(&harness.loopback)));
  1757      let failed_session = Session::new(Arc::clone(&failed_transport) as Arc<dyn Transport>)
  1758          .with_clock(Clock::Fixed(T0));
  1759      let journal = Arc::new(RecordingMutationJournal::default());
  1760      let mut interrupted = Drop::open(
  1761          &failed_session,
  1762          capability.clone(),
  1763          recovery.roots().persona(scope),
  1764      )
  1765      .await
  1766      .unwrap();
  1767      interrupted.set_mutation_journal(journal.clone());
  1768      assert!(interrupted.edit(&document("expected")).await.is_err());
  1769      let mutation = journal
  1770          .prepared
  1771          .lock()
  1772          .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
  1773          .clone();
```

### `crates/fubix-client/tests/protocol.rs:1786-1806`

```text
  1786          capability,
  1787          recovery.roots().persona(scope),
  1788          vec![predecessor],
  1789          Some(mutation),
  1790          Some(journal.clone()),
  1791      )
  1792      .await;
  1793      assert!(matches!(result, Err(ClientError::Verification(_))));
  1794      assert!(
  1795          journal
  1796              .accepted
  1797              .lock()
  1798              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1799              .is_empty()
  1800      );
  1801      assert!(
  1802          journal
  1803              .rejected
  1804              .lock()
  1805              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1806              .is_empty()
```

### `crates/fubix-client/tests/protocol.rs:2199-2207`

```text
  2199  }
  2200  
  2201  /// §6.2.29: an interrupted creation leaves a link the user can still reach.
  2202  #[tokio::test]
  2203  async fn an_interrupted_creation_is_recoverable_from_the_journal() {
  2204      let directory = tempfile::tempdir().unwrap();
  2205      let store = fubix_client::LocalStore::open(
  2206          &directory.path().join("state.redb"),
  2207          fubix_proto::crypto::SymmetricKey::new([5; 32]),
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:5-15`

```text
     5  The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
     6  
     7  The submission nevertheless contained one critical malicious-service state-machine error and three adjacent assurance defects:
     8  
     9  1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
    10  2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
    11  3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
    12  4. continuous integration still referenced the protocol-v9 executable model from a protocol-v10 tree.
    13  
    14  The accompanying corrected source tree repairs these implementation defects. It is an integration candidate, not a production approval. Clean-device latest-state freshness, browser-origin authenticity, server-idempotency retention, and independently operated witness trust remain system-level deployment requirements.
    15  
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:46-54`

```text
    46  A response emitted by the service is therefore **not evidence of non-commit** unless it is cryptographically or statefully tied to an authenticated remote state that excludes the expected successor.
    47  
    48  # Findings
    49  
    50  ## F10R-01 — Post-commit false rejection erased the only prepared mutation journal
    51  
    52  **Severity:** Critical  
    53  **Class:** state-machine integrity, rollback resistance, crash recovery
    54  
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:57-65`

```text
    57  Let:
    58  
    59  - `P` be the authenticated predecessor Head;
    60  - `S` be the exact expected successor Head;
    61  - `Q` be the canonical signed CAS request persisted in the local journal.
    62  
    63  The client executes:
    64  
    65  ```text
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:81-89`

```text
    81  
    82  ```text
    83  remote Head:       S
    84  local checkpoint:  P
    85  local journal:     absent
    86  ```
    87  
    88  The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.
    89  
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:97-135`

```text
    97  Commit(Q)  does not imply  Reply(Accepted)
    98  Reply(Rejected)  does not imply  ¬Commit(Q)
    99  ```
   100  
   101  The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   102  
   103  ### Correction
   104  
   105  The corrected client follows these rules:
   106  
   107  - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   108  - the exact canonical signed request remains available for byte-for-byte replay;
   109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   110  - exact predecessor state triggers replay of the identical signed request;
   111  - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
   112  - user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.
   113  
   114  ### Required invariant
   115  
   116  ```text
   117  ClearPreparedJournal(Q)
   118      ⇒ AuthenticatedRemoteStateContains(ExpectedSuccessor(Q))
   119         ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
   120  ```
   121  
   122  No service response code alone satisfies this invariant.
   123  
   124  ## F10R-02 — Reconciliation could substitute journal authority for caller authority
   125  
   126  **Severity:** High  
   127  **Class:** capability attenuation, confused deputy
   128  
   129  The journal contains enough material to replay the already signed mutation. That does not authorize the client to replace the capability through which the caller opened the Drop.
   130  
   131  A reconciliation path returning the journal-associated authority creates an authority-substitution hazard. For example:
   132  
   133  ```text
   134  prepared operation authority: Control
   135  current caller capability:     Read
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:140-182`

```text
   140  ### Correction
   141  
   142  The corrected path separates:
   143  
   144  1. authority needed to replay the immutable signed request already in the journal; and
   145  2. authority granted to the newly opened client handle.
   146  
   147  The caller’s supplied capability remains authoritative for the returned handle. Reconciliation cannot silently elevate or replace it.
   148  
   149  ## F10R-03 — Browser journal state could precede durable host persistence
   150  
   151  **Severity:** High  
   152  **Class:** durability boundary, browser/WASM host contract
   153  
   154  A WebAssembly client cannot infer that JavaScript-side or browser-side persistence succeeded merely because it emitted a callback or staged an in-memory object.
   155  
   156  The vulnerable ordering permitted:
   157  
   158  ```text
   159  WASM marks journal prepared
   160  host persistence request is pending or fails
   161  network mutation is sent
   162  process/tab terminates
   163  ```
   164  
   165  The remote successor can then exist without a recoverable local journal.
   166  
   167  ### Correction
   168  
   169  The corrected browser path uses an explicit persistence acknowledgement boundary:
   170  
   171  ```text
   172  serialize exact prepared journal
   173  request host persistence
   174  await successful durable acknowledgement
   175  only then permit network transmission
   176  ```
   177  
   178  Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   179  
   180  The browser host implementation must define what “durable” means for its storage backend. Merely resolving a JavaScript promise before the IndexedDB transaction commits is insufficient.
   181  
   182  ## F10R-04 — Protocol-v10 CI executed or labelled a protocol-v9 model
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:189-197`

```text
   189  The submitted v10 tree retained stale v9 model references. That creates a false assurance signal: the workflow can remain green while protocol-v10 state-machine changes are absent from the exercised model.
   190  
   191  ### Correction
   192  
   193  The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
   194  
   195  - service commit plus `Accepted`;
   196  - service commit plus false `Rejected`;
   197  - exact predecessor replay;
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:234-245`

```text
   234  SUCCESSOR_AUTHENTICATED
   235    -- durable local checkpoint(S) --> SUCCESSOR_DURABLY_ANCHORED
   236  
   237  SUCCESSOR_DURABLY_ANCHORED
   238    -- durable journal removal --> COMPLETE
   239  ```
   240  
   241  A stale journal found with an already anchored successor is a recoverable crash state, not automatic corruption.
   242  
   243  # Security properties after correction
   244  
   245  The corrected implementation is intended to satisfy:
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:248-257`

```text
   248  2. **Response distrust:** no unauthenticated service response proves non-commit.
   249  3. **Successor anchoring:** successful mutation is not exposed as durable success before local successor persistence.
   250  4. **Crash recoverability:** termination at every boundary leaves sufficient state to determine or preserve ambiguity.
   251  5. **Fork resistance:** a higher generation is not accepted merely because its integer is larger.
   252  6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
   253  7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   254  8. **Model correspondence:** the workflow invokes the protocol-v10 model rather than an inherited v9 model.
   255  
   256  # Residual risks and unresolved deployment obligations
   257  
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:271-288`

```text
   271  ```text
   272  unanchored recovery — cryptographic validity established; freshness unknown
   273  ```
   274  
   275  ## R10-02 — Idempotency retention and journal lifetime must be reconciled
   276  
   277  The client may retain a prepared request longer than the server retains its idempotency record.
   278  
   279  If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.
   280  
   281  The protocol must specify:
   282  
   283  - minimum server idempotency retention;
   284  - maximum local journal retention, if any;
   285  - behavior after retention expiration;
   286  - proof requirements for successor descendants;
   287  - operator-visible recovery for irreducibly ambiguous forks.
   288  
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:319-352`

```text
   319  | ID | Assumption | Dependent result | Stress test / falsification probe |
   320  |---|---|---|---|
   321  | A10R-01 | Prepared request persistence survives termination according to the documented durability boundary. | Exact retry and rollback resistance | Terminate before/after write, flush, rename, directory sync, and acknowledgement. |
   322  | A10R-02 | The persisted request bytes are exactly those transmitted. | Request-bound idempotency | Hash and compare stored/transmitted bytes; mutate every field and encoding detail. |
   323  | A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
   324  | A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
   325  | A10R-05 | The browser host acknowledges only committed persistence transactions. | Browser crash recovery | Abort IndexedDB transactions after callback invocation and terminate the tab at each await boundary. |
   326  | A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
   327  | A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
   328  | A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
   329  | A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
   330  | A10R-10 | The release artifact is bound to an immutable reviewed source revision. | Supply-chain assurance | Rebuild twice from clean checkouts and compare every executable byte and manifest signature. |
   331  
   332  # Adversarial test matrix
   333  
   334  | Test | Expected result |
   335  |---|---|
   336  | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   337  | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   339  | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   341  | Return corrupt Head | Fail closed; retain journal. |
   342  | Return unavailable state | Preserve journal; do not report durable success. |
   343  | Crash after prepare before send | Replay exact request from predecessor. |
   344  | Crash after commit before response | Detect exact successor and anchor it. |
   345  | Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
   346  | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   347  | Browser persistence callback rejects | No network mutation is sent. |
   348  | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   349  | Same request ID with changed command | Uniform rejection with no side effect. |
   350  | CI model selection | Protocol-v10 model and false-rejection regression execute. |
   351  
   352  # Complexity
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:379-387`

```text
   379  Time:  O(n)
   380  Temporary space: O(n)
   381  ```
   382  
   383  A transactional local database can reduce routine write amplification without changing the journal invariants.
   384  
   385  # Verification disposition
   386  
   387  The independent command log records every attempted gate and marks unavailable tooling as skipped rather than converting supplied claims into independent results.
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:390-410`

```text
   390  
   391  - structural ZIP validation;
   392  - repository identity and working-tree inspection;
   393  - source-level tracing of native and browser mutation paths;
   394  - exact-request and journal-lifecycle review;
   395  - executable false-rejection model;
   396  - JavaScript, Python, and shell syntax checks where tooling was present;
   397  - WebAssembly header and SHA-256 inspection;
   398  - Rust, Clippy, rustdoc, audit, deny, and repository-model execution where the local toolchain permitted.
   399  
   400  The submitted claim of 500 passing tests remains a supplied result unless the independent command log records a successful local rerun.
   401  
   402  # Self-red-team result
   403  
   404  The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   405  
   406  The correction deliberately does **not** treat ordinary rejection as a terminal state. This can retain a journal longer after a genuine non-commit, but that is the correct fail-closed result under a malicious-service model. Availability inconvenience is preferable to silently discarding the only evidence of a possibly committed successor.
   407  
   408  No production approval is issued. Promotion requires:
   409  
   410  1. independent review of the corrected source delta;
```

### `docs/FUBIX-v10-SECURITY-DISPOSITION.md:4-12`

```text
     4  incompatible remediation boundary.
     5  
     6  | Finding | Disposition |
     7  |---|---|
     8  | F9-01 | Closed: durable-profile preflight; exact canonical signed-request/successor journal before CAS; atomic local anchor after CAS; catalog and post-publish persistence before success; browser host acknowledgements. |
     9  | F9-02 | Closed: recovered checkpoints remain candidates; existing anchors and capabilities are retained; all anchors require exact authenticated ancestry before promotion. |
    10  | F9-03 | Closed as an assurance claim: same-service recovery is always labelled `unanchored; freshness unknown`; witness/quorum classifications require independent evidence. |
    11  | F9-04 | Closed: descriptor authority set, deterministic non-downgrading union, local annotation policy, hard equal-generation fork errors. |
    12  | F9-05 | Closed: epoch derives from immutable creation boundary; recovery detects, removes, and republishes legacy duplicate locations. |
```

### `docs/FUBIX-v10-SECURITY-DISPOSITION.md:26-37`

```text
    26  implemented source changes and locally executed regressions below.
    27  
    28  | Finding | Disposition |
    29  |---|---|
    30  | F10-01 | Closed: the journal stores the complete canonical signed CAS request before send. Recovery validates its signature and all request/predecessor/successor bindings and replays those identical bytes only when the authenticated service state is the exact predecessor. Exact successor and descendant states finalize without reconstruction or replay; unavailable, malformed, corrupt, and forked states preserve the journal. |
    31  | F10-02 | Closed: successor anchoring is idempotent. An already anchored exact successor or newer proven descendant is preserved, the mutation phase can advance again safely, and an anchored-predecessor contradiction fails closed. |
    32  | F10-03 | Closed: equality-only untrusted `Shelf::record` remains strict. Forward advancement uses `AuthenticatedObservation`, an opaque value carrying the exact authorization-manifest lineage produced during authenticated open. CLI, browser, and recovery paths use that API. |
    33  | F10-04 | Closed: CLI purge no longer calls Head mutation finalization. Purge completion is confined to its signed purge state machine; any prior Head intent is reconciled during open. |
    34  
    35  Residual limits remain explicit: same-service recovery is not independent
    36  freshness evidence; transport ambiguity permits at-least-once delivery but the
    37  full-command idempotency commitment makes repeated identical requests one
```

### `docs/IMPLEMENTATION.md:9-17`

```text
     9  ## Load-bearing invariants
    10  
    11  | Invariant | Enforcement | Regression evidence |
    12  |---|---|---|
    13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending Head mutation per Drop is enforced transactionally, and publication/post-publish persistence precede visible success. | exact-byte predecessor replay; exact-successor, descendant, fork, unavailable, corrupt-journal, and double-anchor crash regressions; browser host-ack ordering; executable model |
    14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
    15  | Child epoch has one authority | `ChildSemantic.key_epoch` is authenticated and the enclosing header must match. Store CAS compares persisted semantics, permit, transition, current manifest, and control state. | pre-v10 substitution decode test; honest-store stale-child-after-rotation test |
    16  | Selection lineage is exact | Head state/manifest, child semantics/body, permits, inventory, reservations, transition, and authorization intent all carry the lineage. Ordinary operations require equality; Rotation and Repair advance exactly once. | store lineage tests; executable and TLA+ models |
    17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
```

### `docs/IMPLEMENTATION.md:30-38`

```text
    30  | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v10 executable model |
    31  | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
    32  | Releases bind immutable source | Staging requires clean committed `HEAD`; manifest v2 binds commit, tree, repository, workflow hash, toolchain, epoch, versions, and assets. Source export allowlists roots from `git archive HEAD` and refuses committed caches/databases. | release-policy and clean-export regressions |
    33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
    34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
    35  | Populated legacy state is never reinterpreted | Protocol, endpoint, envelope, link, local-state, release-manifest, store-schema, and cryptographic-domain namespaces are v10. | schema, label uniqueness/suffix, envelope/link, and release tests |
    36  
    37  ## Protocol and deployment truth
    38  
```

### `docs/PROTOCOL-v10.md:19-32`

```text
    19  canonical signed `CasRequest`. The persisted request is decoded and cross-checked
    20  against the capability, signature, locator, nonce, predecessor, sealed Head,
    21  authority vector, requested expiry, and successor before recovery may use it.
    22  An explicit authenticated rejection during the original attempt removes the
    23  intent. Recovery preserves the journal on every replay error because the remote
    24  Head can race from predecessor to fork between fetch and CAS; unavailable,
    25  malformed, hostile, or missing responses likewise retain it. CAS
    26  acknowledgement atomically advances the local Shelf anchor. A recoverable profile
    27  then publishes the dirty catalog slots, persists the post-publish Shelf, and only
    28  then reports success. Native and browser journals atomically refuse a second
    29  pending Head mutation for the same Drop.
    30  
    31  On restart, recovery opens against the retained trusted checkpoint and the
    32  pending predecessor, never against the unproved successor. Its cases are closed:
```

### `docs/PROTOCOL-v10.md:39-47`

```text
    39    preserve the intent;
    40  - unavailable or malformed state: preserve the intent.
    41  
    42  Anchoring is idempotent when the Shelf already contains the exact successor or a
    43  newer ancestry-proven checkpoint. A locally anchored journal paired with a served
    44  predecessor is a rollback error and is never replayed.
    45  The browser uses explicit host-acknowledged durable-write steps before CAS and
    46  before its operation may return `done`; ordinary end-of-handler localStorage is
    47  not the mutation boundary.
```

### `docs/PROTOCOL-v10.md:165-173`

```text
   165  opens become unreadable. A separate controller-only deletion open authenticates
   166  the current Head, service ACL, authorization ancestry, and every retained
   167  checkpoint without traversing semantic history, so a purged Drop can still be
   168  removed cleanly. Purge has no Head CAS and therefore never invokes Head mutation
   169  journal completion; its own authenticated purge response is its completion
   170  boundary.
   171  
   172  ## Release provenance and source exports
   173  
```

### `docs/PROTOCOL-v10.md:187-195`

```text
   187  
   188  The v10 executable model enumerates crash cuts and the repaired mutation,
   189  recovery, freshness, catalog-merge/clock, quota, Grant-install, pruning, and
   190  post-purge deletion rules. `FubixV10.tla` exhausts a branchable manifest graph
   191  with prepared mutations, atomic local anchoring, publication-before-success,
   192  retained exact checkpoints, and unproved recovery rejection. The v10 ProVerif
   193  model uses the actual stepwise trust shape: historical manifests are signed by
   194  their operation authorizers and delegation evidence is countersigned by the
   195  grantor and delegate; it does not assume the root directly signs every proof.
```

### `docs/asd2-v3-static-evidence.md:2134-2142`

```text
  2134     150 |     /// Two objects are written, in this order: the initial revision, then the
  2135     151 |     /// Head that selects it. If the second write fails the first is an orphan —
  2136     152 |     /// unreachable, and reclaimed at its expiry — which is why the operation
  2137     153 |     /// returns the capability only once both have landed, and why a Shelf records
  2138     154 |     /// the intent in its journal before starting (§6.2.29).
  2139     155 |     pub async fn create(
  2140     156 |         session: &'a Session,
  2141  ```
  2142  
```

### `docs/asd2-v3-static-evidence.md:3040-3048`

```text
  3040  
  3041  ### `crates/fubix-client/src/drop.rs:158`
  3042  
  3043  ```text
  3044     154 |     /// the intent in its journal before starting (§6.2.29).
  3045     155 |     pub async fn create(
  3046     156 |         session: &'a Session,
  3047     157 |         secrets: DropSecrets,
  3048     158 |         persona: PersonaKeys,
```

### `docs/asd2-v3-static-evidence.md:3323-3331`

```text
  3323  ### `crates/fubix-client/src/lib.rs:65`
  3324  
  3325  ```text
  3326      61 | #[cfg(not(target_family = "wasm"))]
  3327      62 | pub use local::{JournalEntry, LocalStore, Phase};
  3328      63 | pub use session::{Accepted, Clock, Session};
  3329      64 | pub use shelf::{Shelf, ShelfProfile};
  3330      65 | pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
  3331      66 | #[cfg(not(target_family = "wasm"))]
```

### `docs/asd2-v7-static-evidence.md:6308-6316`

```text
  6308  
  6309  #### `crates/fubix-client/src/lib.rs:65`
  6310  
  6311  ```text
  6312      62: pub use local::{JournalEntry, LocalStore, Phase};
  6313      63: pub use session::{Accepted, Clock, Session};
  6314      64: pub use shelf::{Shelf, ShelfProfile};
  6315      65: pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
  6316      66: #[cfg(not(target_family = "wasm"))]
```

## Service rejection/error handling

### `crates/fubix-client/src/drop.rs:200-208`

```text
   200          ) {
   201              Ok(())
   202          } else {
   203              Err(ClientError::Verification(
   204                  "checkpoint conflicts with the authenticated Head lineage".into(),
   205              ))
   206          }
   207      }
   208  }
```

### `crates/fubix-client/src/drop.rs:545-553`

```text
   545                  && (pair[0].manifest_digest != pair[1].manifest_digest
   546                      || pair[0].authority_commitment != pair[1].authority_commitment)
   547              {
   548                  return Err(ClientError::Verification(
   549                      "retained checkpoints conflict at the same generation".into(),
   550                  ));
   551              }
   552          }
   553          let (head, head_sealed) = fetch_head(session, &capability).await?;
```

### `crates/fubix-client/src/drop.rs:653-661`

```text
   653                      Ok(accepted) => accepted,
   654                      // A concurrent writer can move from the predecessor to a fork
   655                      // between fetch and replay. Recovery therefore preserves the
   656                      // evidence on every replay error and reclassifies remote state
   657                      // on the next attempt; it never treats a raced conflict as
   658                      // proof that the crash-surviving intent is disposable.
   659                      Err(error) => return Err(error),
   660                  };
   661                  if accepted.generation != mutation.successor.generation
```

### `crates/fubix-client/src/drop.rs:781-789`

```text
   781              self.head.absolute_max_expiry,
   782              &self.authorization_manifests,
   783          ) {
   784              return Err(ClientError::Verification(
   785                  "checkpoint conflicts with the authenticated Head lineage".into(),
   786              ));
   787          }
   788          Ok(())
   789      }
```

### `crates/fubix-client/src/drop.rs:975-983`

```text
   975              }
   976          });
   977          match self.commit(Operation::HeadEdit, next).await {
   978              Ok(_) => {}
   979              Err(ClientError::Conflict) => {
   980                  // The immutable revision already exists. Preserve that exact
   981                  // hash while repeatedly reconciling with the current Head; a
   982                  // fresh edit would orphan the losing ciphertext.
   983                  let orphan = self
```

### `crates/fubix-client/src/drop.rs:1000-1008`

```text
  1000                          state.heads.dedup();
  1001                      });
  1002                      match self.commit(Operation::HeadEdit, next).await {
  1003                          Ok(_) => break,
  1004                          Err(ClientError::Conflict) => {}
  1005                          Err(error) => return Err(error),
  1006                      }
  1007                  }
  1008              }
```

### `crates/fubix-client/src/drop.rs:1117-1125`

```text
  1117      /// Merges every current branch into one revision.
  1118      ///
  1119      /// The merged document takes, for each file name, the version from the
  1120      /// greatest branch hash, and preserves every differing version alongside it
  1121      /// as `<name>.conflict-<branch>`. Deterministic, lossless, and it never
  1122      /// silently discards an edit — which is the property §6.2.5 says a
  1123      /// last-writer-wins design fails to provide.
  1124      pub async fn merge(&mut self) -> Result<Digest> {
  1125          self.capability.require(Rights::MERGE)?;
```

### `crates/fubix-client/src/drop.rs:1552-1564`

```text
  1552                  state.cutover = Some(cutover);
  1553              });
  1554              match self.commit(Operation::HeadRotate, next).await {
  1555                  Ok(_) => return Ok(epoch),
  1556                  Err(ClientError::Conflict) => self.refresh().await?,
  1557                  Err(error) => return Err(error),
  1558              }
  1559          }
  1560          Err(ClientError::Conflict)
  1561      }
  1562  
  1563      /// Changes the expiry, within the immutable maximum.
  1564      pub async fn set_expiry(&mut self, expiry: Timestamp) -> Result<Timestamp> {
```

### `crates/fubix-client/src/drop.rs:1998-2006`

```text
  1998              .await
  1999              .map(|_| ())
  2000      }
  2001  
  2002      /// Writes a new Head, refreshing on conflict so the caller sees a live error.
  2003      #[expect(
  2004          clippy::too_many_lines,
  2005          reason = "one commit pipeline binds the semantic transition, authorization proof, and Head CAS"
  2006      )]
```

### `crates/fubix-client/src/drop.rs:2206-2217`

```text
  2206                      // Only a decoded protocol rejection proves that an honest
  2207                      // service did not linearize this CAS. Missing, malformed,
  2208                      // or otherwise unexpected answers are ambiguous and retain
  2209                      // the exact expected successor for restart reconciliation.
  2210                      if matches!(&error, ClientError::Conflict | ClientError::Refused(_))
  2211                          && let Some(journal) = &self.mutation_journal
  2212                      {
  2213                          journal.rejected(&mutation).await?;
  2214                      }
  2215                      return Err(error);
  2216                  }
  2217              };
```

### `crates/fubix-client/src/drop.rs:2867-2875`

```text
  2867                  head.absolute_max_expiry,
  2868                  &manifests,
  2869              ) {
  2870                  return Err(ClientError::Verification(format!(
  2871                      "checkpoint generation {} is on a conflicting Head lineage",
  2872                      checkpoint.generation
  2873                  )));
  2874              }
  2875          }
```

### `crates/fubix-client/src/drop.rs:3280-3288`

```text
  3280              match merged.files.iter().find(|kept| kept.name == file.name) {
  3281                  Some(kept) if kept == file => {}
  3282                  Some(_) => {
  3283                      let suffix: String = hash.to_hex().chars().take(8).collect();
  3284                      let name = format!("{}.conflict-{suffix}", file.name);
  3285                      if !merged.files.iter().any(|kept| kept.name == name) {
  3286                          merged.files.push(fubix_proto::objects::DocumentFile {
  3287                              name,
  3288                              kind: file.kind.clone(),
```

### `crates/fubix-client/src/drop.rs:3334-3342`

```text
  3334          assert!(
  3335              merged
  3336                  .files
  3337                  .iter()
  3338                  .any(|file| file.name.starts_with("a.txt.conflict-"))
  3339          );
  3340      }
  3341  
  3342      #[test]
```

### `crates/fubix-client/src/drop.rs:3361-3369`

```text
  3361      fn merging_nothing_yields_an_empty_document() {
  3362          assert_eq!(merge_documents(&[]), Document::default());
  3363      }
  3364  
  3365      /// F8-02: witness logging of both branches cannot make a conflicting exact
  3366      /// checkpoint an ancestor of a served higher-generation fork.
  3367      #[test]
  3368      fn higher_generation_and_dual_witnesses_do_not_override_exact_ancestry() {
  3369          let expiry = Timestamp::from_secs(999);
```

### `crates/fubix-client/src/error.rs:29-37`

```text
    29      Unavailable,
    30  
    31      /// Another writer changed the Drop first.
    32      #[error("another editor changed this Drop; reload and try again")]
    33      Conflict,
    34  
    35      /// The service refused the request for a stated reason.
    36      #[error("the service refused the request: {0}")]
    37      Refused(RejectionCode),
```

### `crates/fubix-client/src/error.rs:145-153`

```text
   145      /// Whether retrying the same operation could succeed.
   146      pub const fn is_retryable(&self) -> bool {
   147          matches!(
   148              self,
   149              Self::Conflict
   150                  | Self::Transport(TransportError::Unreachable(_))
   151                  | Self::Refused(RejectionCode::RateLimited)
   152          )
   153      }
```

### `crates/fubix-client/src/local.rs:223-231`

```text
   223                  .anchor_mutation(mutation, self.profile, self.roots.clone())
   224          })
   225      }
   226  
   227      fn rejected<'a>(
   228          &'a self,
   229          mutation: &'a PendingMutation,
   230      ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
   231          Box::pin(async move { self.open()?.complete_mutation(mutation.request_nonce) })
```

### `crates/fubix-client/src/mutation.rs:228-236`

```text
   228      ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>>;
   229  
   230      /// Removes an intent after an authenticated rejection proves CAS did not
   231      /// commit. Transport ambiguity must never call this method.
   232      fn rejected<'a>(
   233          &'a self,
   234          mutation: &'a PendingMutation,
   235      ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>>;
   236  }
```

### `crates/fubix-client/src/session.rs:510-519`

```text
   510              expiry,
   511              absolute_max_expiry,
   512          }),
   513          ResponseKind::Unavailable => Err(ClientError::Unavailable),
   514          ResponseKind::Rejected(RejectionCode::Conflict) => Err(ClientError::Conflict),
   515          ResponseKind::Rejected(code) => Err(ClientError::Refused(code)),
   516          other => Err(unexpected(&other)),
   517      }
   518  }
   519  
```

### `crates/fubix-client/src/shelf.rs:536-544`

```text
   536                  && (existing.head_locator != incoming.head_locator
   537                      || existing.absolute_max_expiry != incoming.absolute_max_expiry)
   538              {
   539                  return Err(ClientError::Verification(
   540                      "recovery conflicts with the retained Drop identity".into(),
   541                  ));
   542              }
   543  
   544              let mut checkpoints = Vec::new();
```

### `crates/fubix-client/src/shelf.rs:1207-1215`

```text
  1207          && (left.manifest_digest != right.manifest_digest
  1208              || left.authority_commitment != right.authority_commitment)
  1209      {
  1210          return Err(ClientError::Verification(
  1211              "catalog checkpoints conflict at the same generation".into(),
  1212          ));
  1213      }
  1214      Ok(())
  1215  }
```

### `crates/fubix-client/src/status.rs:320-328`

```text
   320      }
   321  
   322      /// The statement that must always be visible and must never be dismissible.
   323      ///
   324      /// §5.1.3, §26.20, and conflict `C6`. Every competitor omits it. It is
   325      /// simultaneously the honest thing to say and the only defensible position:
   326      /// a web-delivered end-to-end encrypted application can be defeated by the
   327      /// party that serves it, and pretending otherwise is the one failure mode
   328      /// that no amount of cryptography repairs.
```

### `crates/fubix-client/tests/protocol.rs:226-234`

```text
   226  #[derive(Debug, Default)]
   227  struct RecordingMutationJournal {
   228      prepared: Mutex<Vec<PendingMutation>>,
   229      accepted: Mutex<Vec<PendingMutation>>,
   230      rejected: Mutex<Vec<PendingMutation>>,
   231  }
   232  
   233  impl MutationJournal for RecordingMutationJournal {
   234      fn prepare<'a>(
```

### `crates/fubix-client/tests/protocol.rs:256-269`

```text
   256              Ok(())
   257          })
   258      }
   259  
   260      fn rejected<'a>(
   261          &'a self,
   262          mutation: &'a PendingMutation,
   263      ) -> core::pin::Pin<Box<dyn core::future::Future<Output = fubix_client::Result<()>> + 'a>> {
   264          Box::pin(async move {
   265              self.rejected
   266                  .lock()
   267                  .unwrap_or_else(std::sync::PoisonError::into_inner)
   268                  .push(mutation.clone());
   269              Ok(())
```

### `crates/fubix-client/tests/protocol.rs:1025-1033`

```text
  1025      assert_eq!(reopened.document().unwrap(), document("repaired"));
  1026  }
  1027  
  1028  /// Binary regression for the v10 repair-rollback model. A stale predecessor
  1029  /// below the highest local/witnessed checkpoint is rejected while the client is
  1030  /// still read-only; the same authenticated anchors permit repair once storage
  1031  /// serves the current Head, and are committed into the repair certificate.
  1032  #[tokio::test]
  1033  async fn anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing() {
```

### `crates/fubix-client/tests/protocol.rs:1093-1108`

```text
  1093          witnessed: highest,
  1094      };
  1095  
  1096      harness.loopback.rollback.store(true, Ordering::Relaxed);
  1097      let rejected = Drop::open_for_repair(
  1098          &harness.session,
  1099          owner.capability().clone(),
  1100          recovery.roots().persona(scope),
  1101          anchors.clone(),
  1102      )
  1103      .await;
  1104      assert!(matches!(rejected, Err(ClientError::Verification(_))));
  1105  
  1106      harness.loopback.rollback.store(false, Ordering::Relaxed);
  1107      let repair = Drop::open_for_repair(
  1108          &harness.session,
```

### `crates/fubix-client/tests/protocol.rs:1533-1541`

```text
  1533          1
  1534      );
  1535      assert!(
  1536          journal
  1537              .rejected
  1538              .lock()
  1539              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1540              .is_empty()
  1541      );
```

### `crates/fubix-client/tests/protocol.rs:1654-1662`

```text
  1654          1
  1655      );
  1656      assert!(
  1657          journal
  1658              .rejected
  1659              .lock()
  1660              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1661              .is_empty()
  1662      );
```

### `crates/fubix-client/tests/protocol.rs:1799-1807`

```text
  1799              .is_empty()
  1800      );
  1801      assert!(
  1802          journal
  1803              .rejected
  1804              .lock()
  1805              .unwrap_or_else(std::sync::PoisonError::into_inner)
  1806              .is_empty()
  1807      );
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:71-79`

```text
    71  
    72  ```text
    73  validate Q
    74  commit P → S
    75  return Rejected(Conflict)
    76  ```
    77  
    78  The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.
    79  
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:94-111`

```text
    94  The service controls both state mutation and response generation. These events are not atomic from the client’s perspective:
    95  
    96  ```text
    97  Commit(Q)  does not imply  Reply(Accepted)
    98  Reply(Rejected)  does not imply  ¬Commit(Q)
    99  ```
   100  
   101  The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.
   102  
   103  ### Correction
   104  
   105  The corrected client follows these rules:
   106  
   107  - no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
   108  - the exact canonical signed request remains available for byte-for-byte replay;
   109  - a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
   110  - exact predecessor state triggers replay of the identical signed request;
   111  - unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:192-200`

```text
   192  
   193  The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
   194  
   195  - service commit plus `Accepted`;
   196  - service commit plus false `Rejected`;
   197  - exact predecessor replay;
   198  - exact successor reconciliation;
   199  - authenticated descendant handling;
   200  - unrelated fork;
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:221-229`

```text
   221  NONE
   222    -- durable prepare(Q) --> PREPARED
   223  
   224  PREPARED
   225    -- send; accepted/rejected/lost --> REMOTE_AMBIGUOUS
   226  
   227  REMOTE_AMBIGUOUS
   228    -- remote == P --> replay exact Q
   229    -- remote == S --> SUCCESSOR_AUTHENTICATED
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:333-343`

```text
   333  
   334  | Test | Expected result |
   335  |---|---|
   336  | Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
   337  | Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
   338  | Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
   339  | Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
   340  | Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
   341  | Return corrupt Head | Fail closed; retain journal. |
   342  | Return unavailable state | Preserve journal; do not report durable success. |
   343  | Crash after prepare before send | Replay exact request from predecessor. |
```

### `docs/FUBIX-v4-SECURITY-DISPOSITION.md:8-17`

```text
     8  
     9  | Finding | Disposition | Enforced evidence |
    10  |---|---|---|
    11  | F3-01 split-Head splicing | Closed in v4 | signed canonical `HeadManifest`; exact typed commitments for all eight cells; predecessor, scope, nonce, change, epochs, both expiries and authorizer binding; per-cell manifest AEAD tags; manifest CAS; historical-cell, relabel, cross-scope and stale-binding tests |
    12  | F3-02 child self-authorization | Closed in v4 | immutable `ChildContext`; empty child ACL; live Head-shard authorization permit; exact manifest/generation/type/body/expiry/Grant binding; Read/unknown/self-registered/stale creates rejected |
    13  | F3-03 attacker-selected Argon2 | Closed in v4 | network challenge contains only bounded difficulty and server seed; exact issued-challenge comparison; one BLAKE3 verification; legacy cost fields rejected; router body/concurrency limits; Argon2 only local |
    14  | F3-04 child expiry divergence | Closed in v4 | all child fetches gate on the current live Head; create expiry cannot exceed current effective expiry; shorten/create authorization serializes on the Head shard; expiry/tombstone rules forbid resurrection |
    15  | F3-05 arbitrary Persona | Closed for the specified attack | root and delegated Grants bind a countersigned Persona; audit Revision signs scope, Grant commitment and parent manifest/generation; exact Grant/Persona/`APPEND` equality is required; server child authorization requires that Grant live at the parent manifest; rotation requires a new countersigned Grant |
    16  | F3-06 artifact provenance | Mechanism implemented; production custody/run evidence still required | pinned toolchain, deterministic staging, two isolated CI rebuilds and byte comparison, canonical all-asset manifest, exact header inventory, SBOM attestations, detached offline Ed25519 signing and downgrade-aware verification |
    17  | F3-07 witness independence | Protocol mechanism implemented; external deployment still required | exact manifest witness anchor, up to eight receipts, 2-of-N hardened policy floor, per-key consistency roots in encrypted Shelf state/recovery, cross-signed release-authorized rotation, gossip split-root detection, precise non-independence caveat |
```

### `docs/FUBIX-v4-SECURITY-DISPOSITION.md:34-42`

```text
    34  
    35  The committed v4 state-model output is:
    36  
    37  ```text
    38  aggregate splice candidates rejected: 62
    39  child authorization states checked: 48 (2 accepted)
    40  shorten/create serializations checked: 2
    41  INVARIANTS HOLD: no Frankenstate, read-write escalation, Persona substitution, or post-expiry child fetch
    42  ```
```

### `docs/FUBIX-v4-SECURITY-DISPOSITION.md:52-60`

```text
    52  isolated builds produced byte-identical complete release trees. Each canonical
    53  manifest covered eight required artifacts and re-verified, and each WASM audit
    54  found exactly `fubix::host_random`. A temporary Ed25519 key exercised detached
    55  manifest signing and verification; a minimum-version check accepted 0.4.0 and
    56  rejected 0.4.0 when the caller pinned 0.4.1. The temporary key and test artifacts
    57  were removed after the check.
    58  
    59  ## Honest residual boundary
    60  
```

### `docs/FUBIX-v6-SECURITY-DISPOSITION.md:10-24`

```text
    10  | F5-02 32 heads / 16 parents | Implemented | `MAX_PARENTS` equals `MAX_HEADS` (32); exact 32-tip merge and rotation regressions. |
    11  | F5-03 post-cutover old visibility target | Implemented | Scoped readers verify but ignore effects on targets absent from retained current state; full-root validation remains fail-closed; end-to-end regression. |
    12  | F5-04 bare Grant insertion | Implemented | Public `record_grant` removed. Installation requires verified countersigned evidence, durable exact `GrantEnvelope` persistence, then an evidence-derived `HeadDelegate` CAS. |
    13  | F5-05 Grant semantic mismatch | Implemented | Exact version, Drop target/wrapped scope, attribution, current epoch, parent, grantor Persona/signature, recipient acceptance/time, rights, depth, and validity checks. |
    14  | F5-06 authority/cache divergence | Implemented | Signed manifest commits to the canonical clear ACL; every non-root entry is rederived from a complete envelope; fetch reconstructs private cache from the verified ACL; genesis ghost authorities rejected. |
    15  | F5-07 unbounded traversal denial | Implemented as finite protocol budget | Store monotonically limits Revision/Visibility authorizations to 2,048 per Drop; client traversal uses the same bound; object 2,049 is rejected. |
    16  | F5-08 release mutable-path mixing | Implemented | Descriptor-relative no-follow reads, one manifest snapshot, private owned asset/trust snapshots, and same-snapshot monotonic state; six regressions include continuous manifest swapping and symlink refusal. |
    17  | F5-09 narrow formal models | Implemented locally; independent execution pending | v6 Python/TLA+/ProVerif models accept arbitrary authorized messages and express exact transition, persistence, envelope, ACL, cache-divergence, cutover, and budget properties. Python output matches; local TLC exhausted 176,998,901 generated / 698,648 distinct states, depth 10, without violation. ProVerif is unexecuted locally. |
    18  | F5-10 hostile keyfile costs/non-atomic writes | Implemented | Closed KDF profile, 256 MiB/3-pass desktop Argon2id, no-follow regular-file reads, 0600 create-new temporary, fsync/atomic rename/directory fsync, cleanup; unknown-profile and symlink tests. |
    19  | F5-11 unused `TRANSFER` | Removed | Right bit, masks, iteration, and claims removed; authority changes use signed delegation/revocation only. |
    20  | F5-12 weak public PoW | Public profile blocked; defense-in-depth strengthened | Default baseline raised to 20, exact size adds up to eight bits, size is challenge-bound, concurrency reduced to 64. Non-loopback listeners are rejected until global budgets and one-use admission exist. Reverse-proxy exposure remains expressly unsupported. |
    21  | F5-13 unused GrantEnvelope | Implemented | Complete countersigned Grant bodies are public content-addressed immutable children; exact envelope permits gate delegation; clean fetch retrieves and verifies every chain element. |
    22  
    23  ## Residual release and deployment blockers
    24  
```

### `docs/FUBIX-v7-SECURITY-DISPOSITION.md:21-37`

```text
    21  
    22  | Finding | v7 disposition | Evidence |
    23  |---|---|---|
    24  | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, and damaged-history repair/reopen tests |
    25  | F6-02 — Grant acceptance does not prove Invitation/API consent | **Resolved in v7.** Complete signed Invitation evidence is embedded. Acceptance binds the exact offer/Invitation/fresh scoped key/time and requires separately domain-separated Invitation-key and scoped-key proofs; Audit adds Persona evidence. Future issue/accept times are rejected and installation requires a live, bounded-lifetime Invitation. | signature-role tamper, future-time, expiry, offer-binding, and chain tests |
    26  | F6-03 — non-Audit delegation is impossible | **Resolved in v7.** Store authorization is scoped-API based and Persona presence is mode-specific. | delegated create/install/edit/reopen over all three modes |
    27  | F6-04 — public authorship/delegation graph conflicts with anonymity claims | **Claim corrected; metadata remains an accepted limitation.** Mode names and UI describe content evidence only. The protocol explicitly discloses that the service sees per-Drop topology and scoped Grant/API publishers. Strong server-side authorship deniability is not claimed. | `AttributionMode`, CLI/web rendering, README and `PROTOCOL-v7.md` |
    28  | F6-05 — reusable Invitation creates a cross-Drop identity | **Resolved for the bounded Invitation/Drop lifetime in v7.** Pairwise API authority is derived after scope/offer discovery; a global claim permits exact retry and rejects another Grant/Drop; installation requires the Invitation to remain live and its note is documented public. | cross-Drop reuse, expired preaccepted install, and lifetime-bound tests; executable v7 model |
    29  | F6-06 — abandoned authorization permanently consumes history | **Resolved in v7.** Pending and committed history are separate; permits expire after ten minutes; only semantic CAS commits history; delegated writers cannot consume the controller reserve. | collector logic, quota/reserve tests, executable v7 model |
    30  | F6-07 — unbounded non-history child storage and certificate spam | **Resolved at the Drop/Grant boundary in v7.** Object/byte/pending quotas cover every child kind, and one transactional active transition reservation is allowed per semantic child. Global operator capacity remains a deployment gate. | store counters/inventory, quota tests, transition-reservation test |
    31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also invalidates removed-child permits. A signed receipt and backup/replica proof remain open. | deletion, purge-permit, crash-fence, and locator-collision regressions; executable/TLA+ models |
    32  | F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
    33  | F6-10 — unbounded keyfile reads and secret residue | **Substantially resolved; ancestor ownership remains an explicit assumption.** Reads are capped at 4 KiB; sensitive CLI, normalized-passphrase, decoded-file, and opened-plaintext buffers zeroize; final symlinks/unsafe modes are rejected; safe atomic writes never chmod an existing shared parent. The code does not prove ownership of every ancestor. | oversized, unsafe-mode, symlink, shared-parent, and secret-handling tests |
    34  | F6-11 — Visibility hash/signature domain reuse | **Resolved by the incompatible v7 domain cutover.** Child hashing, Revision/Visibility signatures and group attestations, all Grant proof roles, derivations, hashes, and AEAD contexts use purpose-specific labels in one complete uniqueness/suffix-tested registry. | `labels.rs`; label inventory and tests |
    35  
    36  ## Release-gate disposition
    37  
```

### `docs/FUBIX-v8-SECURITY-DISPOSITION.md:26-34`

```text
    26  | F7-03 — repair is not a permit invalidation barrier | **Resolved in code.** Selection lineage exists in every required object and store record. Repair and rotation advance the lineage and quarantine every unconsumed prior-lineage permit and reservation in the same transaction as Head CAS. Persisted old children cannot be ordinarily selected. | `repair_atomically_quarantines_every_prior_lineage_permit`; historical-import integration test; TLA+ model |
    27  | F7-04 — repair can legitimize rollback | **Resolved for the anchored API; explicitly classified otherwise.** Safe repair verifies local, authenticated trusted-device, and independently witnessed checkpoints against the served predecessor before signing and commits the exact evidence/range. A separate API is named unanchored destructive recovery. | `anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing`; `RepairEvidence`; witness consistency verification |
    28  | F7-05 — witness and release assurances depend on trust roots | **The code/claim boundary is explicit; independent roots remain open.** Release manifests cover every staged asset, encode protocol 8, reject downgrade/same-version substitution, support offline distinct-key threshold policy, and are compared across isolated CI rebuilds. Witness receipts require pinned keys and consistency. Same-administration CI and repository pins are not called independent. | release-policy regressions; canonical manifest verification; SHA-pinned CI; README and protocol boundary |
    29  | F7-06 — formal models omit the attacks | **Model scope corrected; independent validation remains open.** The executable model independently varies every adversarial dimension listed by the review. TLA+ covers repair/permit races and checkpoint floors. ProVerif covers proof-carrying authorization correspondence. Python, bounded TLC, and checksum-pinned ProVerif 2.05 completed locally. | v8 Python/TLA+/ProVerif sources and checked outputs |
    30  | F7-07 — clear metadata reveals membership/authority | **Requirement conflict accepted and product claims corrected.** Documentation distinguishes plaintext confidentiality, cross-Drop unlinkability, within-Drop graph visibility, source anonymity, access-pattern privacy, content attribution, and server-visible API authority. | README security table; `PROTOCOL-v8.md` metadata boundary |
    31  
    32  ## Required-v8 action trace
    33  
    34  | Review action | Implementation |
```

### `docs/IMPLEMENTATION.md:17-25`

```text
    17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
    18  | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
    19  | Clean clients do not trust server history authorization | `Capability.genesis_authority` is preserved by read attenuation and countersigned Grant delivery. `verify_authorization_chain` follows every proof below semantic Repair/Historical Import boundaries to that exact root signer and checks nondecreasing declared times. | client open/reopen suite; laundering and substituted-genesis regressions |
    20  | Manifest deltas are operation-exact | `manifest_delta_valid` permits only the cells and policy/epoch counters assigned to each closed `AuthorizedOperation`. | authorization unit suite and store transition tests |
    21  | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
    22  | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
    23  | Unanchored repair makes no rollback claim | Separate `open_for_unanchored_destructive_recovery` and `repair_unanchored_destructive` APIs; the safe `repair` method is unavailable without anchors. | damaged-history recovery integration tests |
    24  | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
    25  | Public/private topology cannot disagree | Revision and Visibility topology exists in authenticated `ChildSemantic`; dedicated open paths reconstruct and cross-check the encrypted object. | semantic mismatch and transition relation tests |
```

### `docs/IMPLEMENTATION.md:36-44`

```text
    36  
    37  ## Protocol and deployment truth
    38  
    39  - `PROTOCOL_VERSION` and the store schema are 10. Pre-v10 links, objects,
    40    requests, local state, release manifests, and populated stores are rejected;
    41    no automatic migration exists.
    42  - The service sees the control anchor, exact within-Drop membership and public
    43    topology, current selections, scoped authority graph, coarse times, and
    44    padded sizes. It does not receive plaintext or secret locator/content keys.
```

### `docs/PROTOCOL-v4.md:64-72`

```text
    64  an operation already linearized; it is not new authorization.
    65  
    66  The required rights are `APPEND` for Revision/Attachment, `HIDE` for Visibility,
    67  and `DELEGATE` for GrantEnvelope. Catalog slots and genesis Heads use separate
    68  self-registration rules. Every other unanchored create is rejected.
    69  
    70  ## 3. Expiry group and clock precedence
    71  
    72  All Drop children inherit one management and availability group anchored by the
```

### `docs/PROTOCOL-v4.md:108-116`

```text
   108  child create. Invalid attribution aborts history reconstruction.
   109  
   110  There is no implicit Persona rotation within a Grant. Rotation is represented by
   111  a new countersigned Grant with a new Grant ID and Persona; a Revision that merely
   112  substitutes a key is rejected. Group-ambiguous and unattributed modes remain
   113  separate protocol modes and make no audit-identity claim.
   114  
   115  ## 5. Admission
   116  
```

### `docs/PROTOCOL-v6.md:20-28`

```text
    20  child. A second exact permit authorizes and persists its transition certificate.
    21  The semantic Head CAS atomically validates and consumes both permits. Random
    22  tips, parentless non-genesis edits, incomplete merges, stale visibility parents,
    23  replayed permits, and certificates for merely authorized-but-unwritten children
    24  are rejected.
    25  
    26  The typed relations are:
    27  
    28  - genesis selects the first parentless revision;
```

### `docs/PROTOCOL-v7.md:91-99`

```text
    91  from offer issuance, and installation requires a still-live Invitation. All
    92  paths also verify Grant validity windows and exact parent attenuation.
    93  
    94  The store maintains a global, expiry-bounded Invitation claim. The same
    95  Invitation/Grant/Drop retry is idempotent; another Grant or Drop is rejected.
    96  Consequently, repeated public authority material cannot silently become a
    97  cross-Drop identity during the Invitation lifetime.
    98  
    99  ## 5. Attribution and observable metadata
```

### `docs/asd13-v5-static-evidence.md:22-30`

```text
    22  ### Release-verifier regression execution
    23  
    24  ```text
    25  test_distinct_threshold_signatures_are_accepted (__main__.ReleaseVerificationTests.test_distinct_threshold_signatures_are_accepted) ... ok
    26  test_incomplete_release_tree_is_rejected (__main__.ReleaseVerificationTests.test_incomplete_release_tree_is_rejected) ... ok
    27  test_one_key_cannot_be_counted_as_two_operators (__main__.ReleaseVerificationTests.test_one_key_cannot_be_counted_as_two_operators) ... ok
    28  test_same_version_cannot_be_replaced_by_another_manifest (__main__.ReleaseVerificationTests.test_same_version_cannot_be_replaced_by_another_manifest) ... ok
    29  
    30  ----------------------------------------------------------------------
```

### `docs/asd13-v5-static-evidence.md:35-46`

```text
    35  
    36  ### Executable model execution
    37  
    38  ```text
    39  commitment fields covered: 20/20; same-nonce mutations rejected: 19/19
    40  foreign delete after accepted nonce: rejected; victim present
    41  epoch cutover: scoped loaded 2 current objects; root loaded all 3
    42  visibility: floor snapshot preserved; Grant/Persona/context mutations rejected
    43  revocation: revoked Grant cannot authorize a later child or event
    44  malicious server: pinned rollback detected; clean-client rollback remains external (clean_client_detects=False)
    45  RESULT: all modeled v5 safety invariants hold
    46  ```
```

### `docs/asd13-v5-static-evidence.md:334-342`

```text
   334      58 | /// Maximum resolved visibility entries carried by one rotation cutover.
   335      59 | pub const MAX_VISIBILITY_SNAPSHOT: usize = 4096;
   336  ```
   337  
   338  ### `crates/fubix-client/src/drop.rs:443-545` — Honest edit publishes a revision by changing the Head selection; conflict handling can accumulate sibling tips
   339  
   340  ```rust
   341     443 |     /// Appends a revision carrying `document` and selects it as the new Head.
   342     444 |     pub async fn edit(&mut self, document: &Document) -> Result<Digest> {
```

### `docs/asd13-v5-static-evidence.md:413-421`

```text
   413     515 |             }
   414     516 |         });
   415     517 |         match self.commit(Operation::HeadEdit, next).await {
   416     518 |             Ok(_) => {}
   417     519 |             Err(ClientError::Conflict) => {
   418     520 |                 // The immutable revision already exists. Preserve that exact
   419     521 |                 // hash while repeatedly reconciling with the current Head; a
   420     522 |                 // fresh edit would orphan the losing ciphertext.
   421     523 |                 let orphan = self
```

### `docs/asd13-v5-static-evidence.md:432-440`

```text
   432     534 |                         state.heads.dedup();
   433     535 |                     });
   434     536 |                     match self.commit(Operation::HeadEdit, next).await {
   435     537 |                         Ok(_) => break,
   436     538 |                         Err(ClientError::Conflict) => {}
   437     539 |                         Err(error) => return Err(error),
   438     540 |                     }
   439     541 |                 }
   440     542 |             }
```

### `docs/asd13-v5-static-evidence.md:449-457`

```text
   449     626 |     /// Merges every current branch into one revision.
   450     627 |     ///
   451     628 |     /// The merged document takes, for each file name, the version from the
   452     629 |     /// greatest branch hash, and preserves every differing version alongside it
   453     630 |     /// as `<name>.conflict-<branch>`. Deterministic, lossless, and it never
   454     631 |     /// silently discards an edit — which is the property §6.2.5 says a
   455     632 |     /// last-writer-wins design fails to provide.
   456     633 |     pub async fn merge(&mut self) -> Result<Digest> {
   457     634 |         self.capability.require(Rights::MERGE)?;
```

### `docs/asd13-v5-static-evidence.md:651-663`

```text
   651     847 |                 state.cutover = Some(cutover);
   652     848 |             });
   653     849 |             match self.commit(Operation::HeadRotate, next).await {
   654     850 |                 Ok(_) => return Ok(epoch),
   655     851 |                 Err(ClientError::Conflict) => self.refresh().await?,
   656     852 |                 Err(error) => return Err(error),
   657     853 |             }
   658     854 |         }
   659     855 |         Err(ClientError::Conflict)
   660  ```
   661  
   662  ### `crates/fubix-client/src/drop.rs:1191-1275` — History is discovered only by traversing from currently selected tips and is bounded at 4096
   663  
```

### `docs/asd13-v5-static-evidence.md:1415-1423`

```text
  1415  
  1416  ### `crates/fubix-client/src/drop.rs:1125-1184` — Client transmits clear authorities derived from the next decrypted Grant state, but the protocol does not authenticate equality inside the Head manifest
  1417  
  1418  ```rust
  1419    1125 |     /// Writes a new Head, refreshing on conflict so the caller sees a live error.
  1420    1126 |     async fn commit(&mut self, operation: Operation, next: HeadState) -> Result<Timestamp> {
  1421    1127 |         next.validate()
  1422    1128 |             .map_err(|error| ClientError::Verification(error.to_string()))?;
  1423    1129 |         let locator = self.locator()?;
```

### `docs/asd13-v5-static-evidence.md:1534-1550`

```text
  1534      83 |           grantCommitment |-> grant, parentManifest |-> head.manifest,
  1535      84 |           parentGeneration |-> head.generation,
  1536      85 |           authorizedWhileLive |-> grant \notin revokedGrants]}
  1537      86 |     /\ UNCHANGED <<head, liveGrants, revokedGrants, visibilityEvents,
  1538      87 |                     nonceClaims, changedRejected, purgeAuthorizations,
  1539      88 |                     deletions, localCheckpoint, servedGeneration,
  1540      89 |                     rollbackDetected>>
  1541      90 | 
  1542      91 | Revoke ==
  1543      92 |   \E grant \in liveGrants \ {"root"}:
  1544      93 |     /\ revokedGrants' = revokedGrants \cup {grant}
  1545      94 |     /\ UNCHANGED <<head, liveGrants, children, visibilityEvents, nonceClaims,
  1546      95 |                     changedRejected, purgeAuthorizations, deletions,
  1547      96 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  1548      97 | 
  1549      98 | AppendVisibility ==
  1550      99 |   \E event \in Events, target \in Objects, grant \in Grants,
```

### `docs/asd13-v5-static-evidence.md:1564-1572`

```text
  1564     113 |          !.visibilityTip = event,
  1565     114 |          !.visibilityState = @ \cup {target}]
  1566     115 |     /\ head'.generation <= MaxGeneration
  1567     116 |     /\ UNCHANGED <<liveGrants, revokedGrants, children, nonceClaims,
  1568     117 |                     changedRejected, purgeAuthorizations, deletions,
  1569     118 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  1570     119 | 
  1571     120 | Rotate ==
  1572     121 |   \E snapshot \in Objects, nextManifest \in Manifests:
```

### `docs/asd13-v5-static-evidence.md:1595-1603`

```text
  1595     144 |                        parentManifest |-> head.manifest,
  1596     145 |                        parentGeneration |-> head.generation,
  1597     146 |                        newEpoch |-> head.epoch + 1]]
  1598     147 |     /\ UNCHANGED <<liveGrants, revokedGrants, visibilityEvents, nonceClaims,
  1599     148 |                     changedRejected, purgeAuthorizations, deletions,
  1600     149 |                     localCheckpoint, servedGeneration, rollbackDetected>>
  1601  ```
  1602  
  1603  ### `crates/fubix-cli/src/keyfile.rs:83-168` — Local keyfile reads unauthenticated Argon2 parameters before AEAD authentication and writes non-atomically before chmod
```

### `docs/asd13-v5-static-evidence.md:1787-1795`

```text
  1787     127 | raw_manifest = manifest_path.read_bytes()
  1788     128 | manifest = json.loads(raw_manifest)
  1789     129 | manifest_digest = hashlib.sha256(raw_manifest).hexdigest()
  1790     130 | if minimum == manifest["package_version"] and prior_digest != manifest_digest:
  1791     131 |     fail("same-version release manifest replacement rejected")
  1792     132 | next_state = {
  1793     133 |     "manifest_sha256": manifest_digest,
  1794     134 |     "package_version": manifest["package_version"],
  1795     135 |     "protocol_version": manifest["protocol_version"],
```

### `docs/asd13-v5-static-evidence.md:1851-1859`

```text
  1851      43 |     return tuple(map(int, pieces))
  1852      44 | 
  1853      45 | current = version(manifest["package_version"])
  1854      46 | if len(sys.argv) == 3 and current < version(sys.argv[2]):
  1855      47 |     raise SystemExit("release downgrade rejected")
  1856      48 | 
  1857      49 | declared = set()
  1858      50 | assets = manifest.get("assets")
  1859      51 | if not isinstance(assets, list):
```

### `docs/asd2-v3-static-evidence.md:1166-1174`

```text
  1166     326 |         ResponseKind::Accepted { generation, expiry, absolute_max_expiry } => {
  1167     327 |             Ok(Accepted { generation, expiry, absolute_max_expiry })
  1168     328 |         }
  1169     329 |         ResponseKind::Unavailable => Err(ClientError::Unavailable),
  1170     330 |         ResponseKind::Rejected(RejectionCode::Conflict) => Err(ClientError::Conflict),
  1171  ```
  1172  
  1173  ### `crates/fubix-client/src/shelf.rs:39`
  1174  
```

### `docs/asd2-v3-static-evidence.md:1471-1479`

```text
  1471  ```text
  1472     475 |         let next = self.head.advance(|state| state.heads = vec![hash]);
  1473     476 |         match self.commit(Operation::HeadEdit, next).await {
  1474     477 |             Ok(_) => {}
  1475     478 |             Err(ClientError::Conflict) => {
  1476     479 |                 // The immutable revision already exists. Preserve that exact
  1477     480 |                 // hash while repeatedly reconciling with the current Head; a
  1478     481 |                 // fresh edit would orphan the losing ciphertext.
  1479     482 |                 let orphan = self
```

### `docs/asd2-v7-static-evidence.md:614-624`

```text
   614      21: 
   615      22: | Finding | v7 disposition | Evidence |
   616      23: |---|---|---|
   617      24: | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, and damaged-history repair/reopen tests |
   618      25: | F6-02 — Grant acceptance does not prove Invitation/API consent | **Resolved in v7.** Complete signed Invitation evidence is embedded. Acceptance binds the exact offer/Invitation/fresh scoped key/time and requires separately domain-separated Invitation-key and scoped-key proofs; Audit adds Persona evidence. Future issue/accept times are rejected and installation requires a live, bounded-lifetime Invitation. | signature-role tamper, future-time, expiry, offer-binding, and chain tests |
   619      26: | F6-03 — non-Audit delegation is impossible | **Resolved in v7.** Store authorization is scoped-API based and Persona presence is mode-specific. | delegated create/install/edit/reopen over all three modes |
   620      27: | F6-04 — public authorship/delegation graph conflicts with anonymity claims | **Claim corrected; metadata remains an accepted limitation.** Mode names and UI describe content evidence only. The protocol explicitly discloses that the service sees per-Drop topology and scoped Grant/API publishers. Strong server-side authorship deniability is not claimed. | `AttributionMode`, CLI/web rendering, README and `PROTOCOL-v7.md` |
   621      28: | F6-05 — reusable Invitation creates a cross-Drop identity | **Resolved for the bounded Invitation/Drop lifetime in v7.** Pairwise API authority is derived after scope/offer discovery; a global claim permits exact retry and rejects another Grant/Drop; installation requires the Invitation to remain live and its note is documented public. | cross-Drop reuse, expired preaccepted install, and lifetime-bound tests; executable v7 model |
   622      29: | F6-06 — abandoned authorization permanently consumes history | **Resolved in v7.** Pending and committed history are separate; permits expire after ten minutes; only semantic CAS commits history; delegated writers cannot consume the controller reserve. | collector logic, quota/reserve tests, executable v7 model |
   623  ```
   624  
```

### `docs/asd2-v7-static-evidence.md:2726-2744`

```text
  2726      11: CONSTANTS Objects, Events, Grants, Nonces, Digests, Manifests,
  2727      12:           MaxGeneration, MaxEpoch
  2728      13: 
  2729      14: VARIABLES head, liveGrants, revokedGrants, children, visibilityEvents,
  2730      15:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  2731      16:           localCheckpoint, servedGeneration, rollbackDetected
  2732      17: 
  2733      18: vars == <<head, liveGrants, revokedGrants, children, visibilityEvents,
  2734      19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  2735  ```
  2736  
  2737  #### `formal/FubixV5.tla:22`
  2738  
  2739  ```text
  2740      19:           nonceClaims, changedRejected, purgeAuthorizations, deletions,
  2741      20:           localCheckpoint, servedGeneration, rollbackDetected>>
  2742      21: 
  2743      22: Can(g, right) == g \in liveGrants /\ g \notin revokedGrants /\
  2744      23:   (g = "root" \/ (g = "editor" /\ right \in {"read", "append", "hide"}))
```

### `docs/asd2-v7-static-evidence.md:2766-2774`

```text
  2766  
  2767  ```text
  2768      49:   /\ visibilityEvents = {}
  2769      50:   /\ nonceClaims = {}
  2770      51:   /\ changedRejected = {}
  2771      52:   /\ purgeAuthorizations = {}
  2772      53:   /\ deletions = {}
  2773      54:   /\ localCheckpoint = 1
  2774      55:   /\ servedGeneration = 1
```

### `docs/asd2-v7-static-evidence.md:2782-2790`

```text
  2782      59:   \E n \in Nonces, d \in Digests:
  2783      60:     /\ n \notin {claim.nonce : claim \in nonceClaims}
  2784      61:     /\ nonceClaims' = nonceClaims \cup {[nonce |-> n, digest |-> d]}
  2785      62:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
  2786      63:                     visibilityEvents, changedRejected, purgeAuthorizations,
  2787      64:                     deletions, localCheckpoint, servedGeneration,
  2788      65:                     rollbackDetected>>
  2789      66: 
  2790      67: RejectChangedCommand ==
```

### `docs/asd2-v7-static-evidence.md:2794-2802`

```text
  2794  
  2795  ```text
  2796      68:   \E claim \in nonceClaims, d \in Digests:
  2797      69:     /\ d # claim.digest
  2798      70:     /\ changedRejected' = changedRejected \cup {[nonce |-> claim.nonce, digest |-> d]}
  2799      71:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
  2800      72:                     visibilityEvents, nonceClaims, purgeAuthorizations,
  2801      73:                     deletions, localCheckpoint, servedGeneration,
  2802      74:                     rollbackDetected>>
```

### `docs/asd2-v7-static-evidence.md:2811-2819`

```text
  2811      83:           grantCommitment |-> grant, parentManifest |-> head.manifest,
  2812      84:           parentGeneration |-> head.generation,
  2813      85:           authorizedWhileLive |-> grant \notin revokedGrants]}
  2814      86:     /\ UNCHANGED <<head, liveGrants, revokedGrants, visibilityEvents,
  2815      87:                     nonceClaims, changedRejected, purgeAuthorizations,
  2816      88:                     deletions, localCheckpoint, servedGeneration,
  2817      89:                     rollbackDetected>>
  2818      90: 
  2819  ```
```

### `docs/asd2-v7-static-evidence.md:2825-2833`

```text
  2825      91: Revoke ==
  2826      92:   \E grant \in liveGrants \ {"root"}:
  2827      93:     /\ revokedGrants' = revokedGrants \cup {grant}
  2828      94:     /\ UNCHANGED <<head, liveGrants, children, visibilityEvents, nonceClaims,
  2829      95:                     changedRejected, purgeAuthorizations, deletions,
  2830      96:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2831      97: 
  2832      98: AppendVisibility ==
  2833  ```
```

### `docs/asd2-v7-static-evidence.md:2852-2860`

```text
  2852     113:          !.visibilityTip = event,
  2853     114:          !.visibilityState = @ \cup {target}]
  2854     115:     /\ head'.generation <= MaxGeneration
  2855     116:     /\ UNCHANGED <<liveGrants, revokedGrants, children, nonceClaims,
  2856     117:                     changedRejected, purgeAuthorizations, deletions,
  2857     118:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2858     119: 
  2859     120: Rotate ==
  2860     121:   \E snapshot \in Objects, nextManifest \in Manifests:
```

### `docs/asd2-v7-static-evidence.md:2880-2888`

```text
  2880     144:                        parentManifest |-> head.manifest,
  2881     145:                        parentGeneration |-> head.generation,
  2882     146:                        newEpoch |-> head.epoch + 1]]
  2883     147:     /\ UNCHANGED <<liveGrants, revokedGrants, visibilityEvents, nonceClaims,
  2884     148:                     changedRejected, purgeAuthorizations, deletions,
  2885     149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  2886     150: 
  2887     151: AuthorizePurge ==
  2888     152:   \E d \in Digests,
```

### `docs/asd2-v7-static-evidence.md:2898-2906`

```text
  2898     156:          [anchor |-> head.anchor, digest |-> d, manifest |-> head.manifest,
  2899     157:           generation |-> head.generation, operation |-> operation,
  2900     158:           final |-> final, durable |-> TRUE]}
  2901     159:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
  2902     160:                     visibilityEvents, nonceClaims, changedRejected, deletions,
  2903  ```
  2904  
  2905  #### `formal/FubixV5.tla:164`
  2906  
```

### `docs/asd2-v7-static-evidence.md:2926-2944`

```text
  2926     172:           digest |-> authorization.digest,
  2927     173:           manifest |-> authorization.manifest,
  2928     174:           generation |-> authorization.generation]}
  2929     175:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
  2930     176:                     visibilityEvents, nonceClaims, changedRejected,
  2931  ```
  2932  
  2933  #### `formal/FubixV5.tla:184`
  2934  
  2935  ```text
  2936     181:   /\ localCheckpoint' = head.generation
  2937     182:   /\ servedGeneration' = head.generation
  2938     183:   /\ rollbackDetected' = FALSE
  2939     184:   /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
  2940     185:                   visibilityEvents, nonceClaims, changedRejected,
  2941     186:                   purgeAuthorizations, deletions>>
  2942     187: 
  2943     188: MaliciousServeOld ==
  2944     189:   \E generation \in 1..head.generation:
```

### `docs/asd2-v7-static-evidence.md:2950-2958`

```text
  2950     189:   \E generation \in 1..head.generation:
  2951     190:     /\ servedGeneration' = generation
  2952     191:     /\ rollbackDetected' = (generation < localCheckpoint)
  2953     192:     /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
  2954     193:                     visibilityEvents, nonceClaims, changedRejected,
  2955     194:                     purgeAuthorizations, deletions, localCheckpoint>>
  2956     195: 
  2957     196: Next == ClaimCommand \/ RejectChangedCommand \/ CreateChild \/ Revoke \/
  2958     197:         AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
```

### `docs/asd2-v7-static-evidence.md:2975-2983`

```text
  2975  #### `formal/FubixV5.tla:217`
  2976  
  2977  ```text
  2978     214:     \E claim \in nonceClaims:
  2979     215:       claim.nonce = rejected.nonce /\ rejected.digest # claim.digest
  2980     216: 
  2981     217: DeleteRequiresExactDurableAuthorization ==
  2982     218:   \A deletion \in deletions:
  2983     219:     \E authorization \in purgeAuthorizations:
```

### `docs/asd2-v7-static-evidence.md:3060-3068`

```text
  3060  
  3061  ```text
  3062     270: ModelBound ==
  3063     271:   /\ Cardinality(nonceClaims) <= 1
  3064     272:   /\ Cardinality(changedRejected) <= 1
  3065     273:   /\ Cardinality(purgeAuthorizations) <= 1
  3066     274:   /\ Cardinality(deletions) <= 1
  3067     275: 
  3068     276: Spec == Init /\ [][Next]_vars
```

### `docs/asd2-v7-static-evidence.md:3101-3109`

```text
  3101  #### `formal/FubixV6.tla:136`
  3102  
  3103  ```text
  3104     133:     /\ UNCHANGED <<head, children, permits, transitions, historyCount,
  3105     134:                     clearACL, authorityCommitment, envelopes, rejected>>
  3106     135: 
  3107     136: Next == CreateArbitraryChild \/ PersistExactChildPermit \/ PublishAuthorizedProposal \/
  3108     137:         RejectInvalidProposal \/ InstallGrantEnvelope \/ MutateIgnoredEncryptedCache
  3109     138: 
```

### `docs/asd2-v7-static-evidence.md:3739-3747`

```text
  3739      50: //! > a registered authority may a response be specific.**
  3740      51: //!
  3741      52: //! An unauthenticated prober therefore learns one bit — "the server is up" — from
  3742      53: //! every locator it tries, while an authorized client still gets a usable
  3743      54: //! conflict or quota error.
  3744      55: 
  3745      56: use core::fmt;
  3746      57: 
  3747      58: use crate::codec::{self, Decode, Encode, Reader, Writer};
```

### `docs/asd2-v7-static-evidence.md:3884-3892`

```text
  3884     144:                        parentManifest |-> head.manifest,
  3885     145:                        parentGeneration |-> head.generation,
  3886     146:                        newEpoch |-> head.epoch + 1]]
  3887     147:     /\ UNCHANGED <<liveGrants, revokedGrants, visibilityEvents, nonceClaims,
  3888     148:                     changedRejected, purgeAuthorizations, deletions,
  3889     149:                     localCheckpoint, servedGeneration, rollbackDetected>>
  3890     150: 
  3891     151: AuthorizePurge ==
  3892  ```
```

### `docs/asd2-v7-static-evidence.md:4709-4721`

```text
  4709    1047:                 state.cutover = Some(cutover);
  4710    1048:             });
  4711    1049:             match self.commit(Operation::HeadRotate, next).await {
  4712    1050:                 Ok(_) => return Ok(epoch),
  4713    1051:                 Err(ClientError::Conflict) => self.refresh().await?,
  4714    1052:                 Err(error) => return Err(error),
  4715    1053:             }
  4716    1054:         }
  4717    1055:         Err(ClientError::Conflict)
  4718  ```
  4719  
  4720  #### `crates/fubix-client/src/drop.rs:1071`
  4721  
```

### `docs/asd2-v7-static-evidence.md:4920-4932`

```text
  4920  #### `formal/FubixV6.tla:16`
  4921  
  4922  ```text
  4923      13:           clearACL, authorityCommitment, encryptedGrantCache, envelopes,
  4924      14:           rejected
  4925      15: 
  4926      16: vars == <<head, children, permits, transitions, historyCount,
  4927      17:           clearACL, authorityCommitment, encryptedGrantCache, envelopes,
  4928      18:           rejected>>
  4929      19: 
  4930      20: ChildIds == {child.id : child \in children}
  4931      21: PermitIds == {permit.child : permit \in permits}
  4932  ```
```

## Caller/link authority preservation

### `.github/workflows/fubix-v10-journal-model.yml:25-29`

```text
    25            grep -Fq 'vulnerable journal retained: False' <<<"$output"
    26            grep -Fq 'fixed journal retained after rejection: True' <<<"$output"
    27            grep -Fq 'fixed reconciliation: anchored-successor' <<<"$output"
    28            grep -Fq 'fixed successor anchored: True' <<<"$output"
    29            grep -Fq 'fixed preserves caller authority: True' <<<"$output"
```

### `crates/fubix-client/src/drop.rs:6-14`

```text
     6  //! Head        independently encrypted cells, compare-and-swapped as one bundle
     7  //!   ├─ heads[]           hashes of the current revision tips
     8  //!   ├─ visibility_tip    hash of the newest visibility event
     9  //!   ├─ key_epoch         which content key seals everything at this epoch
    10  //!   └─ grants[]          the authority set, mirrored to the service
    11  //!
    12  //! Revision    immutable, addressed by its own hash, parents named by hash
    13  //! Visibility  immutable, append-only chain, addressed by its own hash
    14  //! ```
```

### `crates/fubix-client/src/drop.rs:39-55`

```text
    39  use std::future::Future;
    40  use std::pin::Pin;
    41  use std::sync::Arc;
    42  
    43  use fubix_proto::capability::{Capability, ContentAccess};
    44  use fubix_proto::codec::{Decode, Encode};
    45  use fubix_proto::crypto::{Digest, SymmetricKey};
    46  use fubix_proto::ids::{EventId, GrantId, Locator, ROOT_GRANT_ID, RevisionId};
    47  use fubix_proto::keys::{DropSecrets, LocatorKey, PersonaKeys};
    48  use fubix_proto::objects::head::MAX_WITNESSES;
    49  use fubix_proto::objects::{
    50      AttributionMode, Audience, AuthorizationIntent, AuthorizedOperation, Checkpoint, ChildContext,
    51      Discriminator, Document, DocumentPatch, EpochCutover, GrantAuthorityPolicy, GrantRecord,
    52      HeadAuthorization, HeadChange, HeadState, HeadTransition, MAX_AUTHORIZATION_PROOFS,
    53      MAX_HISTORY_OBJECTS, ObjectHeader, ObjectKind, PayloadKind, PolicyTransitionEvidence,
    54      PriorHistoryPolicy, RepairEvidence, Revision, RevisionBody, SealedObject, TransitionKind,
    55      TransitionRef, VisibilityBody, VisibilityEvent, VisibilityMark, VisibilityTimeSource,
```

### `crates/fubix-client/src/drop.rs:59-67`

```text
    59  use fubix_proto::rights::Rights;
    60  use fubix_proto::sigil::Sigil;
    61  use fubix_proto::suite::Version;
    62  use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    63  use fubix_proto::wire::{Operation, ServerAuthority, StoredObject, body_hash};
    64  
    65  use crate::error::{ClientError, Result};
    66  use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
    67  use crate::session::Session;
```

### `crates/fubix-client/src/drop.rs:158-166`

```text
   158  /// A Drop, opened against a service.
   159  #[derive(Debug)]
   160  pub struct Drop<'a> {
   161      session: &'a Session,
   162      capability: Capability,
   163      persona: PersonaKeys,
   164      head: HeadState,
   165      head_sealed: SealedObject,
   166      revisions: BTreeMap<Digest, Revision>,
```

### `crates/fubix-client/src/drop.rs:179-192`

```text
   179  
   180  /// Opaque proof that a Head and its authorization lineage were authenticated
   181  /// together by [`Drop::open_checked_many`].
   182  ///
   183  /// Callers may retain and pass this value to the Shelf, but cannot construct or
   184  /// alter it. That separates ancestry-proven checkpoint advancement from the
   185  /// deliberately stricter untrusted import path.
   186  #[derive(Debug, Clone)]
   187  pub struct AuthenticatedObservation {
   188      pub(crate) capability: Capability,
   189      pub(crate) head: HeadState,
   190      pub(crate) manifest: Digest,
   191      pub(crate) authorization_manifests: BTreeMap<u64, (Digest, Digest)>,
   192  }
```

### `crates/fubix-client/src/drop.rs:209-217`

```text
   209  
   210  /// A controller-only recovery handle that has authenticated the Head but has
   211  /// deliberately not trusted or traversed the current history.
   212  ///
   213  /// Its restricted interface prevents a caller from accidentally treating
   214  /// unverified history as an ordinary opened Drop. The only state-changing path
   215  /// is a quarantining repair, which returns a normal fully usable [`Drop`].
   216  #[derive(Debug)]
   217  pub struct RepairDrop<'a> {
```

### `crates/fubix-client/src/drop.rs:228-236`

```text
   228  
   229  impl DeletionDrop<'_> {
   230      /// Scope being removed.
   231      pub const fn scope(&self) -> fubix_proto::ids::DropScope {
   232          self.drop.capability.scope
   233      }
   234  
   235      /// Deletes the Head and the server's complete child inventory.
   236      pub async fn delete(&mut self) -> Result<()> {
```

### `crates/fubix-client/src/drop.rs:239-247`

```text
   239  }
   240  
   241  /// Authenticated inputs required before a repair may claim rollback safety.
   242  /// `trusted_devices` contains the highest checkpoint obtained from each other
   243  /// trusted device; the caller is responsible for authenticating that exchange.
   244  #[derive(Debug, Clone, PartialEq, Eq)]
   245  pub struct RepairAnchors {
   246      /// Highest checkpoint retained locally by the repairing device.
   247      pub local: Checkpoint,
```

### `crates/fubix-client/src/drop.rs:282-290`

```text
   282      ///
   283      /// Two objects are written, in this order: the initial revision, then the
   284      /// Head that selects it. If the second write fails the first is an orphan —
   285      /// unreachable, and reclaimed at its expiry — which is why the operation
   286      /// returns the capability only once both have landed, and why a Shelf records
   287      /// the intent in its journal before starting (§6.2.29).
   288      pub async fn create(
   289          session: &'a Session,
   290          secrets: DropSecrets,
```

### `crates/fubix-client/src/drop.rs:322-344`

```text
   322          let expiry = now
   323              .saturating_add(options.lifetime.min(MAX_LIFETIME))
   324              .min(lifetime.absolute_max_expiry());
   325  
   326          let capability = Capability::owner(
   327              options.version,
   328              secrets.scope,
   329              secrets.root.clone(),
   330              secrets.authority.clone(),
   331          );
   332          let locator_key = secrets.root.locator_key();
   333  
   334          let root_grant = GrantRecord::root_for_attribution(
   335              secrets.authority.public(),
   336              persona.public(),
   337              lifetime.absolute_max_expiry(),
   338              options.attribution,
   339          );
   340          let authorities = vec![authority_from(&root_grant)];
   341  
   342          // Publish an empty, signed genesis Head first. Every immutable child is
   343          // then authorized against this live aggregate state before a later Head
   344          // transition makes it reachable.
```

### `crates/fubix-client/src/drop.rs:358-384`

```text
   358              head_locator,
   359              &locator_key,
   360              secrets.scope,
   361              &head,
   362              &secrets.authority.signing_key(),
   363              ROOT_GRANT_ID,
   364          )?;
   365          session
   366              .create(
   367                  ObjectKind::Head,
   368                  head_locator,
   369                  sealed.clone(),
   370                  authorities,
   371                  None,
   372                  &secrets.authority.signing_key(),
   373                  ROOT_GRANT_ID,
   374                  expiry,
   375              )
   376              .await?;
   377  
   378          let mut drop = Self {
   379              session,
   380              capability,
   381              persona,
   382              head,
   383              head_sealed: sealed,
   384              revisions: BTreeMap::new(),
```

### `crates/fubix-client/src/drop.rs:401-430`

```text
   401          drop.commit(Operation::HeadEdit, next).await?;
   402          Ok(drop)
   403      }
   404  
   405      /// Opens an existing Drop from a capability.
   406      pub async fn open(
   407          session: &'a Session,
   408          capability: Capability,
   409          persona: PersonaKeys,
   410      ) -> Result<Self> {
   411          Self::open_checked(session, capability, persona, None).await
   412      }
   413  
   414      /// Authenticates the current Head and authority set without traversing
   415      /// history, yielding a restricted controller-only repair handle.
   416      ///
   417      /// Use this when ordinary [`Drop::open`] fails because a selected revision,
   418      /// visibility event, or transition chain is missing or malformed. The
   419      /// damaged graph is never decrypted or accepted by this path.
   420      pub async fn open_for_repair(
   421          session: &'a Session,
   422          capability: Capability,
   423          persona: PersonaKeys,
   424          anchors: RepairAnchors,
   425      ) -> Result<RepairDrop<'a>> {
   426          let mut handle = Self::open_for_repair_unchecked(session, capability, persona).await?;
   427          handle.drop.repair_evidence(&anchors).await?;
   428          handle.anchors = Some(anchors);
   429          Ok(handle)
   430      }
```

### `crates/fubix-client/src/drop.rs:433-445`

```text
   433      /// semantic history. Every retained checkpoint still has to be an exact
   434      /// ancestor of the authenticated current Head.
   435      pub async fn open_for_deletion(
   436          session: &'a Session,
   437          capability: Capability,
   438          persona: PersonaKeys,
   439          checkpoints: Vec<Checkpoint>,
   440      ) -> Result<DeletionDrop<'a>> {
   441          let handle = Self::open_for_repair_unchecked(session, capability, persona).await?;
   442          let manifest = handle.drop.head_manifest()?;
   443          for checkpoint in &checkpoints {
   444              crate::shelf::Shelf::verify_checkpoint_floor(handle.drop.head(), manifest, checkpoint)?;
   445              handle.drop.authenticates_checkpoint(checkpoint)?;
```

### `crates/fubix-client/src/drop.rs:448-468`

```text
   448      }
   449  
   450      async fn open_for_repair_unchecked(
   451          session: &'a Session,
   452          capability: Capability,
   453          persona: PersonaKeys,
   454      ) -> Result<RepairDrop<'a>> {
   455          capability.require(Rights::CONTROLLER)?;
   456          let (head, head_sealed) = fetch_head(session, &capability).await?;
   457          let authority = capability
   458              .authority
   459              .as_ref()
   460              .ok_or(ClientError::Unauthorized)?;
   461          if capability.version != head.version
   462              || capability.content.epoch_key(head.key_epoch).is_err()
   463              || head.grant(authority.grant).is_none_or(|record| {
   464                  record.api_public_key != authority.seed.public()
   465                      || !record.authorises(Rights::CONTROLLER, session.now())
   466                      || (head.attribution == AttributionMode::Audit
   467                          && record.delegate_persona != Some(persona.public()))
   468              })
```

### `crates/fubix-client/src/drop.rs:477-485`

```text
   477              checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   478          };
   479          let mut drop = Self {
   480              session,
   481              capability,
   482              persona,
   483              head,
   484              head_sealed,
   485              revisions: BTreeMap::new(),
```

### `crates/fubix-client/src/drop.rs:505-531`

```text
   505      /// Opens damaged history for an explicitly unanchored destructive recovery.
   506      /// The returned handle cannot call the rollback-safe `repair` method.
   507      pub async fn open_for_unanchored_destructive_recovery(
   508          session: &'a Session,
   509          capability: Capability,
   510          persona: PersonaKeys,
   511      ) -> Result<RepairDrop<'a>> {
   512          let mut handle = Self::open_for_repair_unchecked(session, capability, persona).await?;
   513          handle.anchors = None;
   514          Ok(handle)
   515      }
   516  
   517      /// Opens a Drop only after comparing its Head with a locally pinned
   518      /// checkpoint. The check happens before following any history links.
   519      pub async fn open_checked(
   520          session: &'a Session,
   521          capability: Capability,
   522          persona: PersonaKeys,
   523          checkpoint: Option<Checkpoint>,
   524      ) -> Result<Self> {
   525          Self::open_checked_many(
   526              session,
   527              capability,
   528              persona,
   529              checkpoint.into_iter().collect(),
   530          )
   531          .await
```

### `crates/fubix-client/src/drop.rs:534-557`

```text
   534      /// Opens only after proving the served Head is an exact descendant of every
   535      /// retained anchor. Equal-generation disagreement is a hard fork error.
   536      pub async fn open_checked_many(
   537          session: &'a Session,
   538          capability: Capability,
   539          persona: PersonaKeys,
   540          mut checkpoints: Vec<Checkpoint>,
   541      ) -> Result<Self> {
   542          checkpoints.sort_unstable_by_key(|checkpoint| checkpoint.generation);
   543          for pair in checkpoints.windows(2) {
   544              if pair[0].generation == pair[1].generation
   545                  && (pair[0].manifest_digest != pair[1].manifest_digest
   546                      || pair[0].authority_commitment != pair[1].authority_commitment)
   547              {
   548                  return Err(ClientError::Verification(
   549                      "retained checkpoints conflict at the same generation".into(),
   550                  ));
   551              }
   552          }
   553          let (head, head_sealed) = fetch_head(session, &capability).await?;
   554          for previous in &checkpoints {
   555              let manifest = head_sealed
   556                  .header
   557                  .head_manifest
```

### `crates/fubix-client/src/drop.rs:567-575`

```text
   567              checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
   568          };
   569          let mut drop = Self {
   570              session,
   571              capability,
   572              persona,
   573              head,
   574              head_sealed,
   575              revisions: BTreeMap::new(),
```

### `crates/fubix-client/src/drop.rs:606-648`

```text
   606      /// expected successor in its authorization lineage. Forks and unavailable
   607      /// responses leave the journal untouched.
   608      pub fn open_reconciling_mutation(
   609          session: &'a Session,
   610          capability: Capability,
   611          persona: PersonaKeys,
   612          mut trusted_checkpoints: Vec<Checkpoint>,
   613          pending: Option<PendingMutation>,
   614          journal: Option<Arc<dyn MutationJournal>>,
   615      ) -> Pin<Box<dyn Future<Output = Result<Self>> + 'a>> {
   616          Box::pin(async move {
   617              let Some(mutation) = pending else {
   618                  return Self::open_checked_many(session, capability, persona, trusted_checkpoints)
   619                      .await;
   620              };
   621              let journal = journal.ok_or_else(|| {
   622                  ClientError::LocalState("pending mutation has no durability journal".into())
   623              })?;
   624              let mutation_capability = Capability::parse(&mutation.capability)?;
   625              if mutation.scope != capability.scope
   626                  || mutation_capability.scope != capability.scope
   627                  || mutation_capability.head_locator()? != capability.head_locator()?
   628              {
   629                  return Err(ClientError::LocalState(
   630                      "pending mutation belongs to a different Drop".into(),
   631                  ));
   632              }
   633              let prepared = mutation.prepared_request(&mutation_capability)?;
   634              let predecessor = mutation.predecessor.clone().ok_or_else(|| {
   635                  ClientError::LocalState("Head mutation journal has no predecessor".into())
   636              })?;
   637              trusted_checkpoints.push(predecessor.clone());
   638              let mut drop =
   639                  Self::open_checked_many(session, mutation_capability, persona, trusted_checkpoints)
   640                      .await?;
   641              let current_manifest = drop.head_manifest()?;
   642              let at_predecessor = drop.head.generation == predecessor.generation
   643                  && current_manifest == predecessor.manifest_digest
   644                  && drop.head.authority_commitment() == predecessor.authority_commitment;
   645  
   646              if at_predecessor {
   647                  if mutation.phase != MutationPhase::Prepared {
   648                      return Err(ClientError::Verification(
```

### `crates/fubix-client/src/drop.rs:677-695`

```text
   677      }
   678  
   679      /// Re-reads the Head and the history.
   680      pub async fn refresh(&mut self) -> Result<()> {
   681          let (head, head_sealed) = fetch_head(self.session, &self.capability).await?;
   682          let retained_manifest = self
   683              .head_sealed
   684              .header
   685              .head_manifest
   686              .ok_or(ClientError::Tampered)?
   687              .commitment();
   688          let retained = Checkpoint {
   689              generation: self.head.generation,
   690              manifest_digest: retained_manifest,
   691              authority_commitment: self.head.authority_commitment(),
   692              absolute_max_expiry: self.head.absolute_max_expiry,
   693              observed_at: self.session.now(),
   694              witness_tree_heads: self
   695                  .head
```

### `crates/fubix-client/src/error.rs:1-12`

```text
     1  //! Client errors.
     2  //!
     3  //! The error type distinguishes what a user can act on from what they cannot.
     4  //! `Unavailable` is deliberately coarse — the service will not say whether an
     5  //! object is missing, expired, deleted, or beyond the caller's authority, and the
     6  //! client must not invent a distinction the protocol refuses to make.
     7  
     8  use fubix_proto::capability::CapabilityError;
     9  use fubix_proto::objects::{DocumentError, GrantError, ObjectError, RevisionError};
    10  use fubix_proto::wire::RejectionCode;
    11  
    12  use crate::transport::TransportError;
```

### `crates/fubix-client/src/error.rs:17-31`

```text
    17      /// The service could not be reached, or answered unintelligibly.
    18      #[error(transparent)]
    19      Transport(#[from] TransportError),
    20  
    21      /// The object is missing, expired, deleted, or beyond this capability.
    22      ///
    23      /// The service does not distinguish these, so neither does this error. §16.3
    24      /// makes that indistinguishability a requirement, and a client that guessed
    25      /// would be inventing an oracle the protocol went to some trouble to remove.
    26      #[error(
    27          "that Drop is not available: it may never have existed, may have expired, may have been deleted, or may be outside this capability"
    28      )]
    29      Unavailable,
    30  
    31      /// Another writer changed the Drop first.
```

### `crates/fubix-client/src/error.rs:35-44`

```text
    35      /// The service refused the request for a stated reason.
    36      #[error("the service refused the request: {0}")]
    37      Refused(RejectionCode),
    38  
    39      /// This capability does not permit the requested operation.
    40      #[error("this link does not carry the authority for that")]
    41      Unauthorized,
    42  
    43      /// Decryption or authentication failed.
    44      ///
```

### `crates/fubix-client/src/error.rs:70-80`

```text
    70      /// The content violates a structural limit.
    71      #[error(transparent)]
    72      Document(#[from] DocumentError),
    73  
    74      /// The capability could not be parsed.
    75      #[error(transparent)]
    76      Capability(CapabilityError),
    77  
    78      /// Local state could not be read or written.
    79      #[error("local state: {0}")]
    80      LocalState(String),
```

### `crates/fubix-client/src/error.rs:95-110`

```text
    95      #[error("the service asked for more work than this client is configured to do")]
    96      AdmissionTooExpensive,
    97  }
    98  
    99  impl From<CapabilityError> for ClientError {
   100      fn from(error: CapabilityError) -> Self {
   101          match error {
   102              // A capability that does not carry the authority for an operation is
   103              // an authorization answer, not a parsing one; conflating them would
   104              // report "malformed link" for an ordinary read-only link.
   105              CapabilityError::InsufficientAuthority => Self::Unauthorized,
   106              other => Self::Capability(other),
   107          }
   108      }
   109  }
   110  
```

### `crates/fubix-client/src/grants.rs:7-19`

```text
     7  //!                 authorization key, and hands it over out of band
     8  //! 2. offer        grantor seals content material to the Invitation's HPKE key
     9  //!                 and signs the canonical offer with its installed API key
    10  //! 3. countersign  delegate verifies the offer, signs its acceptance, and only
    11  //!                 then holds a usable capability
    12  //! ```
    13  //!
    14  //! The delegate generates its own authorization keypair, so the grantor creates
    15  //! authority for the delegate without ever holding a copy of it. §6.2.10 records
    16  //! what happens without step 1's signature — anyone could mint a Grant naming any
    17  //! sender — and §6.2.13 records what happens without step 3: "Countersign"
    18  //! becomes a product word with no cryptography behind it.
    19  //!
```

### `crates/fubix-client/src/grants.rs:23-34`

```text
    23  //! comparison, exactly as it presents a Sigil.
    24  
    25  use std::collections::BTreeMap;
    26  
    27  use fubix_proto::capability::{AuthorityGrant, Capability, ContentAccess};
    28  use fubix_proto::crypto::{Signature, SymmetricKey, VerifyingKey, hpke, kdf};
    29  use fubix_proto::ids::{GrantId, InvitationId};
    30  use fubix_proto::keys::{AuthoritySeed, PersonaKeys};
    31  use fubix_proto::objects::{
    32      AttributionMode, Grant, GrantAcceptance, GrantOffer, GrantQuota, GrantRecord, Invitation,
    33      TargetScope, WrappedCapabilities,
    34  };
```

### `crates/fubix-client/src/grants.rs:48-56`

```text
    48  pub struct Delegate {
    49      /// The Invitation to hand to the grantor.
    50      pub invitation: Invitation,
    51      hpke_private: hpke::PrivateKey,
    52      authority: AuthoritySeed,
    53  }
    54  
    55  impl Delegate {
    56      /// Creates and signs an Invitation.
```

### `crates/fubix-client/src/grants.rs:61-83`

```text
    61          requested_rights: Rights,
    62          expiry: Timestamp,
    63          note: impl Into<String>,
    64      ) -> Self {
    65          let (hpke_private, hpke_public, authority) =
    66              Invitation::derive_keys(device_root, invitation_id, suite);
    67          let invitation = Invitation::create(
    68              Version::with_suite(suite),
    69              invitation_id,
    70              hpke_public,
    71              &authority,
    72              requested_rights,
    73              expiry,
    74              note,
    75          );
    76          Self {
    77              invitation,
    78              hpke_private,
    79              authority,
    80          }
    81      }
    82  
    83      /// A locally rendered fingerprint of this Invitation, for out-of-band comparison.
```

### `crates/fubix-client/src/grants.rs:99-107`

```text
    99              .map_err(ClientError::from)
   100      }
   101  
   102      /// Verifies an offer and countersigns it, yielding the Grant and a usable
   103      /// capability.
   104      ///
   105      /// The offer's signature, its rights, its validity window, and the
   106      /// capabilities it seals are all checked *before* anything is accepted. A
   107      /// delegate that stores first and verifies later has already accepted.
```

### `crates/fubix-client/src/grants.rs:111-119`

```text
   111          grantor_signature: Signature,
   112          root_rights: Rights,
   113          now: Timestamp,
   114          persona: &PersonaKeys,
   115      ) -> Result<(Grant, Capability)> {
   116          self.countersign_inner(offer, grantor_signature, None, root_rights, now, persona)
   117      }
   118  
   119      /// Verifies and accepts an offer descended from `parent`.
```

### `crates/fubix-client/src/grants.rs:123-131`

```text
   123          grantor_signature: Signature,
   124          parent: &Grant,
   125          now: Timestamp,
   126          persona: &PersonaKeys,
   127      ) -> Result<(Grant, Capability)> {
   128          self.countersign_inner(
   129              offer,
   130              grantor_signature,
   131              Some(parent),
```

### `crates/fubix-client/src/grants.rs:142-165`

```text
   142          parent: Option<&Grant>,
   143          root_rights: Rights,
   144          now: Timestamp,
   145          persona: &PersonaKeys,
   146      ) -> Result<(Grant, Capability)> {
   147          if offer.invitation != self.invitation || offer.version != self.invitation.version {
   148              return Err(ClientError::Verification(
   149                  "this offer was not made to this invitation".into(),
   150              ));
   151          }
   152          self.invitation.verify(now)?;
   153  
   154          let capabilities = offer.unwrap_capabilities(&self.hpke_private)?;
   155          let delegate_authority = self.scoped_authority(capabilities.scope, offer.hash());
   156          let content_persona =
   157              (offer.attribution == AttributionMode::Audit).then_some(persona.signing_key());
   158          let acceptance = GrantAcceptance::sign(
   159              &offer,
   160              &self.authority,
   161              &delegate_authority,
   162              content_persona,
   163              now,
   164          );
   165          let grant = Grant {
```

### `crates/fubix-client/src/grants.rs:168-226`

```text
   168              acceptance,
   169          };
   170          grant.verify(parent, root_rights, now)?;
   171  
   172          let capability = capability_from(&grant, &capabilities, &delegate_authority)?;
   173          Ok((grant, capability))
   174      }
   175  
   176      /// The delegate's authorization identity.
   177      pub const fn authority(&self) -> &AuthoritySeed {
   178          &self.authority
   179      }
   180  
   181      fn scoped_authority(
   182          &self,
   183          scope: fubix_proto::ids::DropScope,
   184          offer: fubix_proto::crypto::Digest,
   185      ) -> AuthoritySeed {
   186          let root = SymmetricKey::new(*self.authority.expose());
   187          let seed = kdf::derive::<32>(
   188              &root,
   189              &[
   190                  fubix_proto::labels::DELEGATE_API_SEED,
   191                  scope.as_bytes(),
   192                  offer.as_bytes(),
   193              ],
   194          );
   195          AuthoritySeed::from_secret(seed)
   196      }
   197  }
   198  
   199  /// Builds the capability a delegate holds after countersigning.
   200  fn capability_from(
   201      grant: &Grant,
   202      capabilities: &WrappedCapabilities,
   203      authority: &AuthoritySeed,
   204  ) -> Result<Capability> {
   205      let epochs: BTreeMap<u32, SymmetricKey> = capabilities.epochs.clone();
   206      if epochs.is_empty() && grant.offer.rights.contains(Rights::READ) {
   207          return Err(ClientError::Verification(
   208              "the grant claims read authority but carries no content key".into(),
   209          ));
   210      }
   211      Ok(Capability {
   212          version: grant.offer.version,
   213          scope: capabilities.scope,
   214          genesis_authority: capabilities.genesis_authority,
   215          rights: grant.offer.rights,
   216          content: ContentAccess::Scoped {
   217              locator_key: capabilities.locator_key.clone(),
   218              epochs,
   219          },
   220          authority: Some(AuthorityGrant {
   221              grant: grant.offer.grant_id,
   222              seed: AuthoritySeed::from_secret(SymmetricKey::new(*authority.expose())),
   223          }),
   224      })
   225  }
   226  
```

### `crates/fubix-client/src/grants.rs:230-238`

```text
   230      /// Exactly what the delegate may do.
   231      pub rights: Rights,
   232      /// Not valid before.
   233      pub valid_from: Timestamp,
   234      /// Not valid at or after. Clamped to the Drop's expiry by the caller.
   235      pub valid_until: Timestamp,
   236      /// How many further levels of delegation this Grant permits.
   237      pub max_delegation_depth: u8,
   238      /// Per-Grant total and operation-class resource ceilings.
```

### `crates/fubix-client/src/grants.rs:273-313`

```text
   273  
   274  /// Assembles and signs a Grant offer.
   275  ///
   276  /// `available` is the grantor's own rights: the offer is attenuated to them, so a
   277  /// grantor cannot delegate authority it does not hold (`R-GRANT-02`).
   278  #[expect(
   279      clippy::too_many_arguments,
   280      reason = "a Grant offer binds eight independent terms"
   281  )]
   282  pub fn make_offer(
   283      version: Version,
   284      grant_id: GrantId,
   285      scope: fubix_proto::ids::DropScope,
   286      genesis_authority: VerifyingKey,
   287      locator_key: &fubix_proto::keys::LocatorKey,
   288      epoch_keys: &BTreeMap<u32, SymmetricKey>,
   289      attribution: AttributionMode,
   290      invitation: &Invitation,
   291      terms: &OfferTerms,
   292      available: Rights,
   293      content_key_epoch: u32,
   294      grantor_authority: &AuthoritySeed,
   295      now: Timestamp,
   296  ) -> Result<(GrantOffer, Signature)> {
   297      make_offer_inner(
   298          version,
   299          grant_id,
   300          scope,
   301          genesis_authority,
   302          locator_key,
   303          epoch_keys,
   304          attribution,
   305          invitation,
   306          terms,
   307          available,
   308          content_key_epoch,
   309          grantor_authority,
   310          now,
   311          None,
   312      )
   313  }
```

### `crates/fubix-client/src/grants.rs:320-344`

```text
   320  pub fn make_suboffer(
   321      version: Version,
   322      grant_id: GrantId,
   323      scope: fubix_proto::ids::DropScope,
   324      genesis_authority: VerifyingKey,
   325      locator_key: &fubix_proto::keys::LocatorKey,
   326      epoch_keys: &BTreeMap<u32, SymmetricKey>,
   327      attribution: AttributionMode,
   328      invitation: &Invitation,
   329      terms: &OfferTerms,
   330      available: Rights,
   331      content_key_epoch: u32,
   332      grantor_authority: &AuthoritySeed,
   333      now: Timestamp,
   334      parent: &Grant,
   335  ) -> Result<(GrantOffer, Signature)> {
   336      if version != parent.offer.version
   337          || parent.record().grant_id == grant_id
   338          || parent.offer.target != TargetScope::Drop(scope)
   339          || parent.offer.attribution != attribution
   340          || parent.acceptance.delegate_api_public_key != grantor_authority.public()
   341          || !parent.offer.rights.contains(Rights::DELEGATE)
   342          || parent.offer.max_delegation_depth == 0
   343          || now < parent.offer.valid_from
   344          || now.is_at_or_after(parent.offer.valid_until)
```

### `crates/fubix-client/src/grants.rs:355-371`

```text
   355      make_offer_inner(
   356          version,
   357          grant_id,
   358          scope,
   359          genesis_authority,
   360          locator_key,
   361          epoch_keys,
   362          attribution,
   363          invitation,
   364          terms,
   365          available,
   366          content_key_epoch,
   367          grantor_authority,
   368          now,
   369          Some(parent),
   370      )
   371  }
```

### `crates/fubix-client/src/grants.rs:377-393`

```text
   377  fn make_offer_inner(
   378      version: Version,
   379      grant_id: GrantId,
   380      scope: fubix_proto::ids::DropScope,
   381      genesis_authority: VerifyingKey,
   382      locator_key: &fubix_proto::keys::LocatorKey,
   383      epoch_keys: &BTreeMap<u32, SymmetricKey>,
   384      attribution: AttributionMode,
   385      invitation: &Invitation,
   386      terms: &OfferTerms,
   387      available: Rights,
   388      content_key_epoch: u32,
   389      grantor_authority: &AuthoritySeed,
   390      now: Timestamp,
   391      parent: Option<&Grant>,
   392  ) -> Result<(GrantOffer, Signature)> {
   393      invitation.verify(now)?;
```

### `crates/fubix-client/src/grants.rs:406-414`

```text
   406      }
   407  
   408      let capabilities = WrappedCapabilities {
   409          scope,
   410          genesis_authority,
   411          locator_key: locator_key.clone(),
   412          epochs,
   413          attribution,
   414      };
```

### `crates/fubix-client/src/grants.rs:421-435`

```text
   421          terms.valid_until,
   422          terms.max_delegation_depth,
   423          terms.quota,
   424          invitation,
   425          grantor_authority.public(),
   426          now,
   427          parent.map(Grant::hash),
   428          content_key_epoch,
   429          &capabilities,
   430      )?;
   431      let signature = grantor_authority.signing_key().sign(
   432          fubix_proto::labels::GRANT_OFFER_SIGNATURE,
   433          &fubix_proto::codec::Encode::to_canonical(&offer),
   434      );
   435      Ok((offer, signature))
```

### `crates/fubix-client/src/grants.rs:467-522`

```text
   467          _grantor: &PersonaKeys,
   468          delegate: &Delegate,
   469          terms: &OfferTerms,
   470          available: Rights,
   471      ) -> Result<(Grant, Capability)> {
   472          let mut epoch_keys = BTreeMap::new();
   473          for epoch in &terms.epochs {
   474              epoch_keys.insert(*epoch, secrets.root.epoch_key(*epoch));
   475          }
   476          let (offer, signature) = make_offer(
   477              Version::with_suite(delegate.invitation.version.suite),
   478              GrantId::from_bytes([7; 16]),
   479              secrets.scope,
   480              secrets.authority.public(),
   481              &secrets.root.locator_key(),
   482              &epoch_keys,
   483              AttributionMode::Audit,
   484              &delegate.invitation,
   485              terms,
   486              available,
   487              0,
   488              &secrets.authority,
   489              NOW,
   490          )?;
   491          let persona = PersonaKeys::from_seed(SymmetricKey::new([77; 32]));
   492          delegate.countersign(offer, signature, available, NOW, &persona)
   493      }
   494  
   495      #[test]
   496      fn a_countersigned_grant_yields_a_working_capability() {
   497          let secrets = DropSecrets::generate().unwrap();
   498          let grantor = PersonaKeys::from_seed(SymmetricKey::new([1; 32]));
   499          let delegate = delegate(2, Rights::EDITOR, Suite::Classical);
   500          let terms = OfferTerms::editor(later(1800), 0);
   501  
   502          let (grant, capability) =
   503              issue(&secrets, &grantor, &delegate, &terms, Rights::CONTROLLER).unwrap();
   504  
   505          assert_eq!(capability.rights, Rights::EDITOR);
   506          assert_eq!(capability.scope, secrets.scope);
   507          assert_eq!(capability.genesis_authority, secrets.authority.public());
   508          assert_eq!(capability.head_locator().unwrap(), secrets.head_locator());
   509          assert_eq!(
   510              capability.content.epoch_key(0).unwrap(),
   511              secrets.root.epoch_key(0)
   512          );
   513          assert_eq!(grant.record().grant_id, GrantId::from_bytes([7; 16]));
   514  
   515          // The delegate holds its own authorization key, and it is not the grantor's.
   516          let authority = capability.authority.as_ref().unwrap();
   517          assert_ne!(authority.seed.public(), delegate.invitation.api_public_key);
   518          assert_ne!(authority.seed.public(), secrets.authority.public());
   519      }
   520  
   521      /// §13.5: a delegate receives only the epochs it was granted.
   522      #[test]
```

### `crates/fubix-client/src/grants.rs:533-564`

```text
   533          let (offer, signature) = make_offer(
   534              Version::CURRENT,
   535              GrantId::from_bytes([8; 16]),
   536              secrets.scope,
   537              secrets.authority.public(),
   538              &secrets.root.locator_key(),
   539              &epoch_keys,
   540              AttributionMode::Audit,
   541              &delegate.invitation,
   542              &terms,
   543              Rights::CONTROLLER,
   544              2,
   545              &secrets.authority,
   546              NOW,
   547          )
   548          .unwrap();
   549          let persona = PersonaKeys::from_seed(SymmetricKey::new([78; 32]));
   550          let (_, capability) = delegate
   551              .countersign(offer, signature, Rights::CONTROLLER, NOW, &persona)
   552              .unwrap();
   553  
   554          assert!(capability.content.epoch_key(2).is_ok());
   555          assert!(
   556              capability.content.epoch_key(1).is_err(),
   557              "a prior epoch must not be reachable"
   558          );
   559          assert!(
   560              capability.content.epoch_key(3).is_err(),
   561              "a future epoch must not be reachable"
   562          );
   563      }
   564  
```

### `crates/fubix-client/src/grants.rs:574-582`

```text
   574              valid_until: later(2400),
   575              max_delegation_depth: 2,
   576              epochs: vec![0],
   577          };
   578          let (parent, parent_capability) = issue(
   579              &secrets,
   580              &root_persona,
   581              &parent_delegate,
   582              &parent_terms,
```

### `crates/fubix-client/src/grants.rs:591-648`

```text
   591          );
   592          let child_delegate = delegate(22, Rights::READER, Suite::Classical);
   593          let child_terms = OfferTerms::read_only(later(1800), 0);
   594          let mut epoch_keys = BTreeMap::new();
   595          epoch_keys.insert(0, parent_capability.content.epoch_key(0).unwrap());
   596          let mut amplified_terms = child_terms.clone();
   597          amplified_terms.quota = GrantQuota::CONTROLLER;
   598          assert!(matches!(
   599              make_suboffer(
   600                  Version::CURRENT,
   601                  GrantId::from_bytes([23; 16]),
   602                  secrets.scope,
   603                  parent_capability.genesis_authority,
   604                  &secrets.root.locator_key(),
   605                  &epoch_keys,
   606                  AttributionMode::Audit,
   607                  &child_delegate.invitation,
   608                  &amplified_terms,
   609                  parent_capability.rights,
   610                  0,
   611                  &parent_capability.authority.as_ref().unwrap().seed,
   612                  NOW,
   613                  &parent,
   614              ),
   615              Err(ClientError::Verification(_))
   616          ));
   617          let (offer, signature) = make_suboffer(
   618              Version::CURRENT,
   619              GrantId::from_bytes([22; 16]),
   620              secrets.scope,
   621              parent_capability.genesis_authority,
   622              &secrets.root.locator_key(),
   623              &epoch_keys,
   624              AttributionMode::Audit,
   625              &child_delegate.invitation,
   626              &child_terms,
   627              parent_capability.rights,
   628              0,
   629              &parent_capability.authority.as_ref().unwrap().seed,
   630              NOW,
   631              &parent,
   632          )
   633          .unwrap();
   634          let child_persona = PersonaKeys::from_seed(SymmetricKey::new([88; 32]));
   635          let (child, capability) = child_delegate
   636              .countersign_subgrant(offer, signature, &parent, NOW, &child_persona)
   637              .unwrap();
   638  
   639          assert_eq!(child.offer.parent_grant_hash, Some(parent.hash()));
   640          assert_eq!(capability.rights, Rights::READER);
   641          assert!(capability.content.epoch_key(0).is_ok());
   642      }
   643  
   644      /// `R-GRANT-02`: a grantor cannot delegate authority it does not hold.
   645      #[test]
   646      fn an_offer_is_attenuated_to_the_grantors_own_rights() {
   647          let secrets = DropSecrets::generate().unwrap();
   648          let grantor = PersonaKeys::from_seed(SymmetricKey::new([1; 32]));
```

### `crates/fubix-client/src/join.rs:9-27`

```text
     9  //! poll, finish when all of them have. It makes no scheduling decisions and needs
    10  //! no waker of its own, because the only thing these futures await is a transport
    11  //! that the driver polls anyway.
    12  //!
    13  //! Bounded by construction: the caller supplies the batch, so the number of
    14  //! requests in flight is the caller's choice rather than the length of the work.
    15  
    16  use core::future::Future;
    17  use core::pin::Pin;
    18  use core::task::{Context, Poll};
    19  
    20  /// Runs every future to completion, polling them together.
    21  ///
    22  /// Results are returned in the order the futures were given, not the order they
    23  /// completed, so a caller can pair them with their inputs positionally.
    24  pub async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    25      JoinAll {
    26          states: futures
    27              .into_iter()
```

### `crates/fubix-client/src/local.rs:25-33`

```text
    25  //! §6.2.29: creating a Drop writes two objects, and a failure between them leaves
    26  //! an orphan the user cannot see and cannot reach. Retrying blindly creates a
    27  //! second Drop. The journal records the intent under a stable operation
    28  //! identifier before the first write, advances through named phases, and — this
    29  //! is the part that matters — retains the capability link, so an interrupted
    30  //! creation can be *surfaced* rather than silently abandoned.
    31  
    32  use std::path::{Path, PathBuf};
    33  
```

### `crates/fubix-client/src/local.rs:110-122`

```text
   110      /// How far it progressed.
   111      pub phase: Phase,
   112      /// When it started, by this device's clock.
   113      pub started_at: Timestamp,
   114      /// The capability link, once there is one.
   115      ///
   116      /// This is what turns a lost write into a recoverable one: even if the Shelf
   117      /// never learned about the Drop, the link is here.
   118      pub capability: Option<String>,
   119      /// Object addresses written so far.
   120      pub locators: Vec<Locator>,
   121  }
   122  
```

### `crates/fubix-client/src/local.rs:126-134`

```text
   126          self.id.encode(map.key(1));
   127          map.key(2).text(&self.operation);
   128          map.key(3).uint(self.phase.code());
   129          self.started_at.encode(map.key(4));
   130          match &self.capability {
   131              None => map.key(5).null(),
   132              Some(link) => map.key(5).text(link),
   133          }
   134          let mut list = map.key(6).array(self.locators.len());
```

### `crates/fubix-client/src/local.rs:148-166`

```text
   148          let phase = Phase::from_code(map.key(3)?.uint()?).ok_or(
   149              fubix_proto::codec::CodecError::Invalid("unknown journal phase"),
   150          )?;
   151          let started_at = Timestamp::decode(map.key(4)?)?;
   152          let capability = map
   153              .key(5)?
   154              .option(|reader| reader.text_max(8192).map(str::to_owned))?;
   155          let locators = map.key(6)?.array(1024)?.collect(Locator::decode)?;
   156          map.end()?;
   157          Ok(Self {
   158              id,
   159              operation,
   160              phase,
   161              started_at,
   162              capability,
   163              locators,
   164          })
   165      }
   166  }
```

### `crates/fubix-client/src/local.rs:463-471`

```text
   463              id: OperationId::random()?,
   464              operation: operation.into(),
   465              phase: Phase::Intended,
   466              started_at,
   467              capability: None,
   468              locators: Vec::new(),
   469          };
   470          self.put_entry(&entry)?;
   471          Ok(entry)
```

### `crates/fubix-client/src/local.rs:592-600`

```text
   592  
   593  #[cfg(test)]
   594  mod tests {
   595      use super::*;
   596      use fubix_proto::capability::Capability;
   597      use fubix_proto::crypto::Digest;
   598      use fubix_proto::ids::RequestNonce;
   599      use fubix_proto::keys::{DropSecrets, RecoveryKey};
   600      use fubix_proto::objects::Checkpoint;
```

### `crates/fubix-client/src/local.rs:637-670`

```text
   637      fn accepted_mutation_atomically_anchors_the_exact_successor() {
   638          let directory = tempfile::tempdir().unwrap();
   639          let recovery = RecoveryKey::generate().unwrap();
   640          let secrets = DropSecrets::generate().unwrap();
   641          let capability = Capability::owner(
   642              Version::CURRENT,
   643              secrets.scope,
   644              secrets.root,
   645              secrets.authority,
   646          );
   647          let successor = Checkpoint {
   648              generation: 7,
   649              manifest_digest: Digest::from_bytes([0x31; 32]),
   650              authority_commitment: Digest::from_bytes([0x32; 32]),
   651              absolute_max_expiry: NOW.saturating_add(fubix_proto::time::MAX_LIFETIME),
   652              observed_at: NOW,
   653              witness_tree_heads: Vec::new(),
   654          };
   655          let predecessor = Checkpoint {
   656              generation: 6,
   657              manifest_digest: Digest::from_bytes([0x21; 32]),
   658              authority_commitment: Digest::from_bytes([0x22; 32]),
   659              absolute_max_expiry: successor.absolute_max_expiry,
   660              observed_at: NOW,
   661              witness_tree_heads: Vec::new(),
   662          };
   663          let mutation = PendingMutation::new(
   664              RequestNonce::from_bytes([0x33; 16]),
   665              "edit",
   666              &capability,
   667              Some(predecessor),
   668              successor.clone(),
   669              NOW.saturating_add(fubix_proto::time::Duration::from_days(30)),
   670              Vec::new(),
```

### `crates/fubix-client/src/local.rs:699-707`

```text
   699              .load_shelf(ShelfProfile::LocalOnly, None)
   700              .unwrap()
   701              .unwrap();
   702          assert_eq!(
   703              shelf.get(capability.scope).unwrap().checkpoint.as_ref(),
   704              Some(&successor)
   705          );
   706  
   707          store.complete_mutation(mutation.request_nonce).unwrap();
```

### `crates/fubix-client/src/local.rs:763-777`

```text
   763          let mut entry = store.begin("create drop", NOW).unwrap();
   764          assert_eq!(entry.phase, Phase::Intended);
   765          entry.locators.push(Locator::from_bytes([1; 32]));
   766          store.advance(&mut entry, Phase::ObjectsWritten).unwrap();
   767          entry.capability = Some("v10/abc".into());
   768          store.advance(&mut entry, Phase::HeadWritten).unwrap();
   769  
   770          let pending = store.pending().unwrap();
   771          assert_eq!(pending.len(), 1);
   772          assert_eq!(pending[0].phase, Phase::HeadWritten);
   773          assert_eq!(pending[0].capability.as_deref(), Some("v10/abc"));
   774          assert!(pending[0].phase.left_something_reachable());
   775          assert!(pending[0].phase.recovery().contains("link is recorded"));
   776  
   777          store.complete(&entry).unwrap();
```

### `crates/fubix-client/src/local.rs:792-808`

```text
   792      fn journal_entries_are_encrypted_at_rest() {
   793          let directory = tempfile::tempdir().unwrap();
   794          let store = store(&directory, 1);
   795          let mut entry = store.begin("create drop", NOW).unwrap();
   796          entry.capability = Some("v10/a-very-distinctive-capability".into());
   797          store.advance(&mut entry, Phase::HeadWritten).unwrap();
   798          drop(store);
   799  
   800          let raw = std::fs::read(directory.path().join("state.redb")).unwrap();
   801          assert!(
   802              !raw.windows(31)
   803                  .any(|window| window == b"v10/a-very-distinctive-capabilit"),
   804              "a capability link appeared in plaintext on disk"
   805          );
   806      }
   807  
   808      #[test]
```

### `crates/fubix-client/src/mutation.rs:8-22`

```text
     8  
     9  use core::future::Future;
    10  use core::pin::Pin;
    11  
    12  use fubix_proto::capability::Capability;
    13  use fubix_proto::codec::{Decode, Encode, Reader, Writer};
    14  use fubix_proto::crypto::{SymmetricKey, aead};
    15  use fubix_proto::ids::{DropScope, RequestNonce};
    16  use fubix_proto::objects::{Checkpoint, ObjectKind, open_head};
    17  use fubix_proto::time::Timestamp;
    18  use fubix_proto::wire::{Operation, authority_set_hash, body_hash, canonical_authority_set_hash};
    19  
    20  use crate::session::PreparedCas;
    21  use crate::{ClientError, Result};
    22  
```

### `crates/fubix-client/src/mutation.rs:48-57`

```text
    48      /// Human-readable operation name, bounded on decode.
    49      pub operation: String,
    50      /// Drop whose Head is changing.
    51      pub scope: DropScope,
    52      /// Capability needed to retain the strongest known authority.
    53      pub capability: String,
    54      /// Exact predecessor, absent only while creating a new Drop.
    55      pub predecessor: Option<Checkpoint>,
    56      /// Exact successor that must be observed on restart.
    57      pub successor: Checkpoint,
```

### `crates/fubix-client/src/mutation.rs:67-85`

```text
    67      /// Builds the intent that must be persisted before the first CAS send.
    68      pub fn new(
    69          request_nonce: RequestNonce,
    70          operation: impl Into<String>,
    71          capability: &Capability,
    72          predecessor: Option<Checkpoint>,
    73          successor: Checkpoint,
    74          expiry: Timestamp,
    75          canonical_request: Vec<u8>,
    76      ) -> Self {
    77          Self {
    78              request_nonce,
    79              operation: operation.into(),
    80              scope: capability.scope,
    81              capability: capability.to_fragment(),
    82              predecessor,
    83              successor,
    84              expiry,
    85              canonical_request,
```

### `crates/fubix-client/src/mutation.rs:88-97`

```text
    88      }
    89  
    90      /// Verifies that every security-relevant journal field is bound by the
    91      /// exact signed request, then reconstructs the replayable request.
    92      pub fn prepared_request(&self, capability: &Capability) -> Result<PreparedCas> {
    93          if capability.scope != self.scope {
    94              return Err(ClientError::Tampered);
    95          }
    96          let predecessor = self.predecessor.as_ref().ok_or_else(|| {
    97              ClientError::LocalState("Head mutation journal has no predecessor".into())
```

### `crates/fubix-client/src/mutation.rs:103-117`

```text
   103              .payload
   104              .header
   105              .head_manifest
   106              .ok_or(ClientError::Tampered)?;
   107          let locator = capability.head_locator()?;
   108          let authority = capability
   109              .authority
   110              .as_ref()
   111              .ok_or(ClientError::Unauthorized)?;
   112          let locator_key = capability.content.locator_key()?;
   113          let head = open_head(&request.payload, locator, &locator_key, capability.scope)?;
   114          let successor_witnesses: Vec<_> = head
   115              .witnesses
   116              .iter()
   117              .map(|receipt| receipt.tree_head)
```

### `crates/fubix-client/src/mutation.rs:121-158`

```text
   121          let successor_generation = predecessor.generation.checked_add(1);
   122          if !head_operation
   123              || context.object_kind != ObjectKind::Head
   124              || request.payload.header.kind != ObjectKind::Head
   125              || manifest.version != capability.version
   126              || head.version != capability.version
   127              || context.locator != locator
   128              || context.request_nonce != self.request_nonce
   129              || context.expected_generation != predecessor.generation
   130              || context.expected_manifest != Some(predecessor.manifest_digest)
   131              || successor_generation != Some(self.successor.generation)
   132              || manifest.generation != self.successor.generation
   133              || manifest.previous != Some(predecessor.manifest_digest)
   134              || manifest.commitment() != self.successor.manifest_digest
   135              || manifest.authority_commitment != self.successor.authority_commitment
   136              || manifest.absolute_max_expiry != self.successor.absolute_max_expiry
   137              || manifest.effective_expiry != self.expiry
   138              || context.requested_expiry != self.expiry
   139              || context.key_epoch != head.key_epoch
   140              || context.grant_id != authority.grant
   141              || context.body_hash != body_hash(&request.payload.to_canonical())
   142              || context.authority_set_hash != authority_set_hash(request.authorities.as_deref())
   143              || request.authorities.as_ref().is_some_and(|authorities| {
   144                  canonical_authority_set_hash(authorities) != head.authority_commitment()
   145              })
   146              || context.control_anchor.is_some()
   147              || head.generation != self.successor.generation
   148              || head.expiry != self.expiry
   149              || head.absolute_max_expiry != self.successor.absolute_max_expiry
   150              || head.authority_commitment() != self.successor.authority_commitment
   151              || successor_witnesses != self.successor.witness_tree_heads
   152              || !request
   153                  .request
   154                  .verify(capability.signing_key()?.verifying_key())
   155          {
   156              return Err(ClientError::LocalState(
   157                  "mutation journal does not match its exact signed CAS request".into(),
   158              ));
```

### `crates/fubix-client/src/mutation.rs:166-174`

```text
   166          let mut map = writer.map(9);
   167          self.request_nonce.encode(map.key(1));
   168          map.key(2).text(&self.operation);
   169          self.scope.encode(map.key(3));
   170          map.key(4).text(&self.capability);
   171          match &self.predecessor {
   172              Some(checkpoint) => checkpoint.encode(map.key(5)),
   173              None => map.key(5).null(),
   174          }
```

### `crates/fubix-client/src/mutation.rs:185-193`

```text
   185          let mut map = reader.map()?;
   186          let request_nonce = RequestNonce::decode(map.key(1)?)?;
   187          let operation = map.key(2)?.text_max(128)?.to_owned();
   188          let scope = DropScope::decode(map.key(3)?)?;
   189          let capability = map.key(4)?.text_max(8192)?.to_owned();
   190          let predecessor = map.key(5)?.option(Checkpoint::decode)?;
   191          let successor = Checkpoint::decode(map.key(6)?)?;
   192          let expiry = Timestamp::decode(map.key(7)?)?;
   193          let phase = MutationPhase::from_code(map.key(8)?.uint()?).ok_or(
```

### `crates/fubix-client/src/mutation.rs:201-209`

```text
   201          Ok(Self {
   202              request_nonce,
   203              operation,
   204              scope,
   205              capability,
   206              predecessor,
   207              successor,
   208              expiry,
   209              canonical_request,
```

### `crates/fubix-client/src/session.rs:7-15`

```text
     7  //!
     8  //! It also owns the admission handshake. §21 makes anonymous admission a
     9  //! structural requirement, and the resulting two-round-trip flow — attempt,
    10  //! receive a challenge, solve it, re-attempt — is mechanical, so it is handled
    11  //! here rather than in every caller.
    12  
    13  use std::sync::Arc;
    14  use std::time::{SystemTime, UNIX_EPOCH};
    15  
```

### `crates/fubix-client/src/session.rs:21-29`

```text
    21  use fubix_proto::time::Timestamp;
    22  use fubix_proto::wire::{
    23      Admission, CasRequest, CreateRequest, FetchRequest, MAX_PURGE_TARGETS, Operation,
    24      PurgeManifest, PurgeRequest, QuotaRequest, QuotaResponse, RejectionCode, RequestContext,
    25      ResponseKind, ServerAuthority, StoredObject, authority_set_hash, body_hash, endpoint,
    26      purge_body, purge_target_set_hash,
    27  };
    28  
    29  use crate::error::{ClientError, Result};
```

### `crates/fubix-client/src/session.rs:192-200`

```text
   192          &self,
   193          kind: ObjectKind,
   194          locator: Locator,
   195          payload: SealedObject,
   196          authorities: Vec<ServerAuthority>,
   197          control: Option<(Locator, u64, Digest)>,
   198          signer: &SigningKey,
   199          grant: GrantId,
   200          requested_expiry: Timestamp,
```

### `crates/fubix-client/src/session.rs:207-215`

```text
   207              locator,
   208              expected_generation: control.map_or(0, |(_, generation, _)| generation),
   209              request_nonce: RequestNonce::random()?,
   210              body_hash: body_hash(&body),
   211              authority_set_hash: authority_set_hash(Some(&authorities)),
   212              requested_expiry,
   213              grant_id: grant,
   214              key_epoch: payload.header.key_epoch,
   215              control_anchor,
```

### `crates/fubix-client/src/session.rs:258-266`

```text
   258          locator: Locator,
   259          expected_generation: u64,
   260          expected_manifest: Option<Digest>,
   261          payload: SealedObject,
   262          authorities: Option<Vec<ServerAuthority>>,
   263          signer: &SigningKey,
   264          grant: GrantId,
   265          requested_expiry: Timestamp,
   266      ) -> Result<Accepted> {
```

### `crates/fubix-client/src/session.rs:278-286`

```text
   278          )
   279          .await
   280      }
   281  
   282      /// Replaces a mutable object using a caller-retained request nonce.
   283      ///
   284      /// This compatibility wrapper prepares canonical bytes and submits them.
   285      /// Durable mutation code uses the separate prepare/submit methods so the
   286      /// complete request is recorded before the service can linearize it.
```

### `crates/fubix-client/src/session.rs:294-302`

```text
   294          locator: Locator,
   295          expected_generation: u64,
   296          expected_manifest: Option<Digest>,
   297          payload: SealedObject,
   298          authorities: Option<Vec<ServerAuthority>>,
   299          signer: &SigningKey,
   300          grant: GrantId,
   301          requested_expiry: Timestamp,
   302          request_nonce: RequestNonce,
```

### `crates/fubix-client/src/session.rs:327-335`

```text
   327          locator: Locator,
   328          expected_generation: u64,
   329          expected_manifest: Option<Digest>,
   330          payload: SealedObject,
   331          authorities: Option<Vec<ServerAuthority>>,
   332          signer: &SigningKey,
   333          grant: GrantId,
   334          requested_expiry: Timestamp,
   335          request_nonce: RequestNonce,
```

### `crates/fubix-client/src/session.rs:341-349`

```text
   341              locator,
   342              expected_generation,
   343              request_nonce,
   344              body_hash: body_hash(&body),
   345              authority_set_hash: authority_set_hash(authorities.as_deref()),
   346              requested_expiry,
   347              grant_id: grant,
   348              key_epoch: payload.header.key_epoch,
   349              control_anchor: None,
```

### `crates/fubix-client/src/session.rs:468-476`

```text
   468              locator,
   469              expected_generation,
   470              request_nonce: RequestNonce::random()?,
   471              body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
   472              authority_set_hash: authority_set_hash(None),
   473              requested_expiry: Timestamp::EPOCH,
   474              grant_id: grant,
   475              key_epoch: 0,
   476              control_anchor: None,
```

### `crates/fubix-client/src/shelf.rs:30-51`

```text
    30  //! is active be stated rather than assumed.
    31  
    32  use std::collections::{BTreeMap, BTreeSet};
    33  
    34  use fubix_proto::capability::Capability;
    35  use fubix_proto::crypto::{Digest, SymmetricKey, kdf};
    36  use fubix_proto::ids::DropScope;
    37  use fubix_proto::keys::{AuthoritySeed, RecoveryKey, RootKeys};
    38  use fubix_proto::objects::catalog::EPOCH_SECS;
    39  use fubix_proto::objects::{
    40      CatalogAuthority, CatalogDescriptor, CatalogSlot, Checkpoint, CheckpointFreshness,
    41      Discriminator, HeadState, ObjectHeader, ObjectKind, SlotAddress,
    42  };
    43  use fubix_proto::padding::Profile;
    44  use fubix_proto::rights::Rights;
    45  use fubix_proto::suite::Version;
    46  use fubix_proto::time::{Duration, MAX_LIFETIME, Timestamp};
    47  use fubix_proto::wire::ServerAuthority;
    48  
    49  use crate::error::{ClientError, Result};
    50  use crate::mutation::PendingMutation;
    51  
```

### `crates/fubix-client/src/shelf.rs:191-241`

```text
   191      pub fn get(&self, scope: DropScope) -> Option<&CatalogDescriptor> {
   192          self.entries.get(&scope)
   193      }
   194  
   195      /// Records a Drop, whatever authority the user actually holds over it.
   196      ///
   197      /// §6.2.30: a recipient holding only a read capability must be able to record
   198      /// the Drop. Requiring a mutation capability, as the reviewed prototype did,
   199      /// makes read-only entries impossible and contradicts ordinary Shelf
   200      /// semantics.
   201      pub fn record(
   202          &mut self,
   203          capability: &Capability,
   204          head: &HeadState,
   205          manifest: Digest,
   206          now: Timestamp,
   207      ) -> Result<()> {
   208          if self.profile == ShelfProfile::Ephemeral {
   209              return Ok(());
   210          }
   211          self.verify_observation(head, manifest, capability.scope)?;
   212          self.record_verified(capability, head, manifest, now)
   213      }
   214  
   215      fn record_verified(
   216          &mut self,
   217          capability: &Capability,
   218          head: &HeadState,
   219          manifest: Digest,
   220          now: Timestamp,
   221      ) -> Result<()> {
   222          let head_locator = capability.head_locator()?;
   223          let checkpoint = Some(Self::checkpoint(head, manifest, now));
   224          let authority = catalog_authority(capability);
   225          let descriptor = if let Some(existing) = self.entries.get(&capability.scope) {
   226              if existing.head_locator != head_locator
   227                  || existing.absolute_max_expiry != head.absolute_max_expiry
   228              {
   229                  return Err(ClientError::Tampered);
   230              }
   231              CatalogDescriptor {
   232                  scope: capability.scope,
   233                  head_locator,
   234                  authorities: merge_authorities(
   235                      existing.authorities.clone(),
   236                      core::iter::once(authority),
   237                      capability.scope,
   238                      head_locator,
   239                  )?,
   240                  title: existing.title.clone(),
   241                  tags: existing.tags.clone(),
```

### `crates/fubix-client/src/shelf.rs:251-261`

```text
   251                  },
   252              }
   253          } else {
   254              CatalogDescriptor {
   255                  scope: capability.scope,
   256                  head_locator,
   257                  authorities: vec![authority],
   258                  title: None,
   259                  tags: Vec::new(),
   260                  created_at: creation_time(head.absolute_max_expiry),
   261                  // §6.2.31: both horizons are taken from the Head, never fabricated
```

### `crates/fubix-client/src/shelf.rs:271-280`

```text
   271                  },
   272              }
   273          };
   274          let created_at = descriptor.created_at;
   275          self.entries.insert(capability.scope, descriptor);
   276          self.mark_dirty(capability.scope, created_at);
   277          Ok(())
   278      }
   279  
   280      /// Records a Head whose exact authorization lineage was authenticated while
```

## Browser persistence acknowledgement

### `.github/workflows/fubix-v10-journal-model.yml:1-5`

```text
     1  name: FUBIX v10 journal-state model
     2  
     3  on:
     4    push:
     5    pull_request:
```

### `.github/workflows/fubix-v10-journal-model.yml:18-29`

```text
    18            python-version: "3.12"
    19        - name: Execute protocol-v10 false-rejection model
    20          run: |
    21            set -euo pipefail
    22            output="$(python3 formal/fubix_v10_false_rejection_journal_model.py)"
    23            printf '%s\n' "$output"
    24            grep -Fq 'server committed successor: True' <<<"$output"
    25            grep -Fq 'vulnerable journal retained: False' <<<"$output"
    26            grep -Fq 'fixed journal retained after rejection: True' <<<"$output"
    27            grep -Fq 'fixed reconciliation: anchored-successor' <<<"$output"
    28            grep -Fq 'fixed successor anchored: True' <<<"$output"
    29            grep -Fq 'fixed preserves caller authority: True' <<<"$output"
```

### `crates/fubix-client/Cargo.toml:1-5`

```text
     1  [package]
     2  name = "fubix-client"
     3  description = "Async client core for the fubix Drop protocol: Shelf, revision DAG, Grants, and transport."
     4  version.workspace = true
     5  edition.workspace = true
```

### `crates/fubix-client/Cargo.toml:13-21`

```text
    13  thiserror.workspace = true
    14  tracing.workspace = true
    15  
    16  # The HTTP transport and durable local state are native-only. On WebAssembly the
    17  # host supplies the network, and there is no filesystem to be durable on; the
    18  # protocol layers above them are identical on both.
    19  [target.'cfg(not(target_family = "wasm"))'.dependencies]
    20  reqwest.workspace = true
    21  redb.workspace = true
```

### `crates/fubix-client/src/drop.rs:62-75`

```text
    62  use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
    63  use fubix_proto::wire::{Operation, ServerAuthority, StoredObject, body_hash};
    64  
    65  use crate::error::{ClientError, Result};
    66  use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
    67  use crate::session::Session;
    68  
    69  /// Largest number of revisions a single traversal will visit.
    70  ///
    71  /// A bound, not a limit on history: it stops a hostile or corrupt graph from
    72  /// making a client walk forever, and it is far above any history a 180-day Drop
    73  /// can accumulate at a sane edit rate.
    74  pub const MAX_TRAVERSAL: usize = MAX_HISTORY_OBJECTS as usize;
    75  
```

### `crates/fubix-client/src/drop.rs:172-180`

```text
   172      authorization_manifests: BTreeMap<u64, (Digest, Digest)>,
   173      historical_grants: Vec<GrantRecord>,
   174      pending_repair_evidence: Option<RepairEvidence>,
   175      pending_policy_evidence: PolicyTransitionEvidence,
   176      mutation_journal: Option<Arc<dyn MutationJournal>>,
   177      options: DropOptions,
   178  }
   179  
   180  /// Opaque proof that a Head and its authorization lineage were authenticated
```

### `crates/fubix-client/src/drop.rs:237-245`

```text
   237          self.drop.delete().await
   238      }
   239  }
   240  
   241  /// Authenticated inputs required before a repair may claim rollback safety.
   242  /// `trusted_devices` contains the highest checkpoint obtained from each other
   243  /// trusted device; the caller is responsible for authenticating that exchange.
   244  #[derive(Debug, Clone, PartialEq, Eq)]
   245  pub struct RepairAnchors {
```

### `crates/fubix-client/src/drop.rs:269-277`

```text
   269          Ok(self.drop)
   270      }
   271  
   272      /// Performs explicitly labelled destructive recovery when no independent
   273      /// checkpoint exists. This makes no cryptographic rollback-safety claim.
   274      pub async fn repair_unanchored_destructive(mut self, document: &Document) -> Result<Drop<'a>> {
   275          self.drop.repair_unanchored_destructive(document).await?;
   276          Ok(self.drop)
   277      }
```

### `crates/fubix-client/src/drop.rs:283-291`

```text
   283      /// Two objects are written, in this order: the initial revision, then the
   284      /// Head that selects it. If the second write fails the first is an orphan —
   285      /// unreachable, and reclaimed at its expiry — which is why the operation
   286      /// returns the capability only once both have landed, and why a Shelf records
   287      /// the intent in its journal before starting (§6.2.29).
   288      pub async fn create(
   289          session: &'a Session,
   290          secrets: DropSecrets,
   291          persona: PersonaKeys,
```

### `crates/fubix-client/src/drop.rs:296-321`

```text
   296      }
   297  
   298      /// Creates a Drop whose first visible Head mutation obeys the same durable
   299      /// success boundary as later mutations.
   300      pub async fn create_journaled(
   301          session: &'a Session,
   302          secrets: DropSecrets,
   303          persona: PersonaKeys,
   304          document: &Document,
   305          options: DropOptions,
   306          journal: Arc<dyn MutationJournal>,
   307      ) -> Result<Self> {
   308          Self::create_inner(session, secrets, persona, document, options, Some(journal)).await
   309      }
   310  
   311      async fn create_inner(
   312          session: &'a Session,
   313          secrets: DropSecrets,
   314          persona: PersonaKeys,
   315          document: &Document,
   316          options: DropOptions,
   317          mutation_journal: Option<Arc<dyn MutationJournal>>,
   318      ) -> Result<Self> {
   319          document.validate()?;
   320          let now = session.now();
   321          let lifetime = Lifetime::new(now);
```

### `crates/fubix-client/src/drop.rs:390-398`

```text
   390              authorization_manifests: BTreeMap::new(),
   391              historical_grants: Vec::new(),
   392              pending_repair_evidence: None,
   393              pending_policy_evidence: PolicyTransitionEvidence::None,
   394              mutation_journal,
   395              options,
   396          };
   397          let revision_hash = drop
   398              .write_new_revision(Vec::new(), PayloadKind::Snapshot, document.to_canonical())
```

### `crates/fubix-client/src/drop.rs:491-499`

```text
   491              authorization_manifests: BTreeMap::new(),
   492              historical_grants: Vec::new(),
   493              pending_repair_evidence: None,
   494              pending_policy_evidence: PolicyTransitionEvidence::None,
   495              mutation_journal: None,
   496              options,
   497          };
   498          drop.verify_authorization_chain().await?;
   499          Ok(RepairDrop {
```

### `crates/fubix-client/src/drop.rs:502-510`

```text
   502          })
   503      }
   504  
   505      /// Opens damaged history for an explicitly unanchored destructive recovery.
   506      /// The returned handle cannot call the rollback-safe `repair` method.
   507      pub async fn open_for_unanchored_destructive_recovery(
   508          session: &'a Session,
   509          capability: Capability,
   510          persona: PersonaKeys,
```

### `crates/fubix-client/src/drop.rs:581-589`

```text
   581              authorization_manifests: BTreeMap::new(),
   582              historical_grants: Vec::new(),
   583              pending_repair_evidence: None,
   584              pending_policy_evidence: PolicyTransitionEvidence::None,
   585              mutation_journal: None,
   586              options,
   587          };
   588          if !checkpoints.is_empty() {
   589              let (locators, manifests, historical_grants) = drop
```

### `crates/fubix-client/src/drop.rs:603-626`

```text
   603      /// Recovery is deliberately predecessor-anchored. If the service still
   604      /// presents that exact predecessor, the stored canonical request is replayed
   605      /// byte-for-byte. Otherwise the served Head must authenticate the exact
   606      /// expected successor in its authorization lineage. Forks and unavailable
   607      /// responses leave the journal untouched.
   608      pub fn open_reconciling_mutation(
   609          session: &'a Session,
   610          capability: Capability,
   611          persona: PersonaKeys,
   612          mut trusted_checkpoints: Vec<Checkpoint>,
   613          pending: Option<PendingMutation>,
   614          journal: Option<Arc<dyn MutationJournal>>,
   615      ) -> Pin<Box<dyn Future<Output = Result<Self>> + 'a>> {
   616          Box::pin(async move {
   617              let Some(mutation) = pending else {
   618                  return Self::open_checked_many(session, capability, persona, trusted_checkpoints)
   619                      .await;
   620              };
   621              let journal = journal.ok_or_else(|| {
   622                  ClientError::LocalState("pending mutation has no durability journal".into())
   623              })?;
   624              let mutation_capability = Capability::parse(&mutation.capability)?;
   625              if mutation.scope != capability.scope
   626                  || mutation_capability.scope != capability.scope
```

### `crates/fubix-client/src/drop.rs:631-639`

```text
   631                  ));
   632              }
   633              let prepared = mutation.prepared_request(&mutation_capability)?;
   634              let predecessor = mutation.predecessor.clone().ok_or_else(|| {
   635                  ClientError::LocalState("Head mutation journal has no predecessor".into())
   636              })?;
   637              trusted_checkpoints.push(predecessor.clone());
   638              let mut drop =
   639                  Self::open_checked_many(session, mutation_capability, persona, trusted_checkpoints)
```

### `crates/fubix-client/src/drop.rs:670-678`

```text
   670                  drop.refresh().await?;
   671              }
   672  
   673              drop.authenticates_checkpoint(&mutation.successor)?;
   674              journal.accepted(&mutation).await?;
   675              Ok(drop)
   676          })
   677      }
   678  
```

### `crates/fubix-client/src/drop.rs:740-749`

```text
   740          &self.capability
   741      }
   742  
   743      /// Installs the durability boundary used by every later Head mutation.
   744      pub fn set_mutation_journal(&mut self, journal: Arc<dyn MutationJournal>) {
   745          self.mutation_journal = Some(journal);
   746      }
   747  
   748      /// The Persona this client writes under.
   749      pub const fn persona(&self) -> &PersonaKeys {
```

### `crates/fubix-client/src/drop.rs:1161-1169`

```text
  1161      }
  1162  
  1163      /// Performs a controller repair without an independent checkpoint. The
  1164      /// method name is intentionally explicit: this is destructive recovery and
  1165      /// does not establish cryptographic rollback safety.
  1166      pub async fn repair_unanchored_destructive(&mut self, document: &Document) -> Result<Digest> {
  1167          let predecessor = self.head_manifest()?;
  1168          let evidence = RepairEvidence {
  1169              local_checkpoint: None,
```

### `crates/fubix-client/src/drop.rs:1184-1192`

```text
  1184  
  1185      async fn repair_evidence(&self, anchors: &RepairAnchors) -> Result<RepairEvidence> {
  1186          if anchors.witnessed.witness_tree_heads.is_empty() {
  1187              return Err(ClientError::Verification(
  1188                  "rollback-safe repair requires an independently witnessed checkpoint".into(),
  1189              ));
  1190          }
  1191          let predecessor = self.head_manifest()?;
  1192          let mut trusted_devices = anchors.trusted_devices.clone();
```

### `crates/fubix-client/src/drop.rs:1768-1776`

```text
  1768          grant.verify(Some(parent), self.capability.rights, self.session.now())?;
  1769          self.install_verified_grant(grant).await
  1770      }
  1771  
  1772      /// Persists the exact countersigned evidence before registering its derived
  1773      /// authority. No API accepts a caller-constructed summary record.
  1774      async fn install_verified_grant(&mut self, grant: &fubix_proto::objects::Grant) -> Result<()> {
  1775          self.capability.require(Rights::DELEGATE)?;
  1776          let manifest = self.head_manifest()?;
```

### `crates/fubix-client/src/drop.rs:2192-2201`

```text
  2192                  checkpoint_for(&next, successor.commitment(), self.session.now()),
  2193                  next.expiry,
  2194                  prepared.canonical().to_vec(),
  2195              );
  2196              if let Some(journal) = &self.mutation_journal {
  2197                  journal.prepare(&mutation).await?;
  2198              }
  2199              let accepted = self
  2200                  .session
  2201                  .submit_prepared_compare_and_swap(&prepared)
```

### `crates/fubix-client/src/drop.rs:2207-2227`

```text
  2207                      // service did not linearize this CAS. Missing, malformed,
  2208                      // or otherwise unexpected answers are ambiguous and retain
  2209                      // the exact expected successor for restart reconciliation.
  2210                      if matches!(&error, ClientError::Conflict | ClientError::Refused(_))
  2211                          && let Some(journal) = &self.mutation_journal
  2212                      {
  2213                          journal.rejected(&mutation).await?;
  2214                      }
  2215                      return Err(error);
  2216                  }
  2217              };
  2218              if accepted.generation != next.generation
  2219                  || accepted.expiry != next.expiry
  2220                  || accepted.absolute_max_expiry != next.absolute_max_expiry
  2221              {
  2222                  // The CAS may have linearized, so this is an ambiguous hostile
  2223                  // acknowledgement. Keep the prepared exact successor for the
  2224                  // same restart reconciliation as a lost response.
  2225                  return Err(ClientError::Tampered);
  2226              }
  2227  
```

### `crates/fubix-client/src/drop.rs:2240-2249`

```text
  2240              self.authorization_manifests.insert(
  2241                  successor.generation,
  2242                  (successor.commitment(), successor.authority_commitment),
  2243              );
  2244              if let Some(journal) = &self.mutation_journal {
  2245                  journal.accepted(&mutation).await?;
  2246              }
  2247              Ok(accepted.expiry)
  2248          })
  2249      }
```

### `crates/fubix-client/src/error.rs:42-50`

```text
    42  
    43      /// Decryption or authentication failed.
    44      ///
    45      /// Reached when a key does not match, or when the service returned something
    46      /// other than what was asked for. Both are treated as hostile, not as a
    47      /// recoverable state (§6.2.19).
    48      #[error("the returned object did not authenticate; it was not what was asked for")]
    49      Tampered,
    50  
```

### `crates/fubix-client/src/grants.rs:16-24`

```text
    16  //! what happens without step 1's signature — anyone could mint a Grant naming any
    17  //! sender — and §6.2.13 records what happens without step 3: "Countersign"
    18  //! becomes a product word with no cryptography behind it.
    19  //!
    20  //! The out-of-band channel matters. An Invitation is not secret, but an attacker
    21  //! who substitutes their own Invitation for the delegate's receives the Grant
    22  //! instead. The interface must present the Invitation's fingerprint for
    23  //! comparison, exactly as it presents a Sigil.
    24  
```

### `crates/fubix-client/src/grants.rs:82-90`

```text
    82  
    83      /// A locally rendered fingerprint of this Invitation, for out-of-band comparison.
    84      ///
    85      /// The grantor and the delegate read this to each other. It is what stops an
    86      /// attacker from substituting their own Invitation and receiving the Grant.
    87      pub fn fingerprint(&self) -> Sigil {
    88          Sigil::from_seed_bytes(&self.invitation.api_public_key.to_bytes())
    89      }
    90  
```

### `crates/fubix-client/src/join.rs:1-8`

```text
     1  //! Concurrency without a runtime.
     2  //!
     3  //! The native client has tokio. The browser client has one thread, no executor,
     4  //! and a host that drives it one poll at a time — and it still needs concurrency,
     5  //! because a Shelf recovery probes several thousand candidate slots and doing
     6  //! that one round trip at a time is a minute of waiting (§11.2).
     7  //!
     8  //! [`join_all`] is the whole of what is needed: poll every sub-future once per
```

### `crates/fubix-client/src/lib.rs:9-17`

```text
     9  //! session     five protocol calls; locators, sealed objects, signed requests
    10  //! drop        revisions, the DAG, visibility, merges, rotation, purge
    11  //! grants      invitation, offer, countersigned acceptance
    12  //! shelf       the collection of Drops, and how it is recovered
    13  //! local       encrypted device state and the transaction journal
    14  //! status      what the interface must say about all of the above
    15  //! ```
    16  //!
    17  //! Only [`transport`] performs I/O with a socket; everything above it is written
```

### `crates/fubix-client/src/lib.rs:33-41`

```text
    33  //!   right that none of them implies another.
    34  //!
    35  //! ## What it cannot do
    36  //!
    37  //! It cannot make a hostile application origin safe (§5.1.3). It cannot detect a
    38  //! service that withholds the newest Head from a device that has never seen this
    39  //! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
    40  //! keeps, or an independent witness. It cannot retract plaintext a reader already
    41  //! holds (§15.6). Each of these is stated at the API that would otherwise seem to
```

### `crates/fubix-client/src/lib.rs:62-71`

```text
    62  };
    63  pub use error::{ClientError, Result};
    64  pub use grants::{Delegate, OfferTerms};
    65  #[cfg(not(target_family = "wasm"))]
    66  pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase};
    67  pub use mutation::{MutationJournal, MutationPhase, PendingMutation};
    68  pub use session::{Accepted, Clock, PreparedCas, Session};
    69  pub use shelf::{Shelf, ShelfProfile};
    70  pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
    71  #[cfg(not(target_family = "wasm"))]
```

### `crates/fubix-client/src/local.rs:1-5`

```text
     1  //! Encrypted local state and the transaction journal.
     2  //!
     3  //! # Fail closed
     4  //!
     5  //! §6.2.19 records a specific and expensive bug: a client that catches every
```

### `crates/fubix-client/src/local.rs:19-31`

```text
    19  //! does ([`LocalStore::discard_unreadable_shelf`]). A user who mistyped a
    20  //! passphrase gets an error; a user whose disk flipped a bit still has their
    21  //! ciphertext.
    22  //!
    23  //! # The journal
    24  //!
    25  //! §6.2.29: creating a Drop writes two objects, and a failure between them leaves
    26  //! an orphan the user cannot see and cannot reach. Retrying blindly creates a
    27  //! second Drop. The journal records the intent under a stable operation
    28  //! identifier before the first write, advances through named phases, and — this
    29  //! is the part that matters — retains the capability link, so an interrupted
    30  //! creation can be *surfaced* rather than silently abandoned.
    31  
```

### `crates/fubix-client/src/local.rs:38-52`

```text
    38  use fubix_proto::time::Timestamp;
    39  use redb::{Database, ReadableDatabase as _, ReadableTable as _, TableDefinition};
    40  
    41  use crate::error::{ClientError, Result};
    42  use crate::mutation::{MutationJournal, MutationPhase, PendingMutation};
    43  use crate::shelf::{Shelf, ShelfProfile};
    44  
    45  /// Encrypted client state, keyed by a short name.
    46  const STATE: TableDefinition<'static, &str, &[u8]> = TableDefinition::new("state");
    47  /// Journal entries, keyed by operation identifier.
    48  const JOURNAL: TableDefinition<'static, &[u8; 16], &[u8]> = TableDefinition::new("journal");
    49  /// Exact signed CAS requests and expected successors, keyed by request nonce.
    50  const MUTATIONS: TableDefinition<'static, &[u8; 16], &[u8]> =
    51      TableDefinition::new("pending_mutations");
    52  
```

### `crates/fubix-client/src/local.rs:101-109`

```text
   101  }
   102  
   103  /// One in-flight or interrupted operation.
   104  #[derive(Debug, Clone, PartialEq, Eq)]
   105  pub struct JournalEntry {
   106      /// The stable identifier under which this operation is retried.
   107      pub id: OperationId,
   108      /// What was being done, for display.
   109      pub operation: String,
```

### `crates/fubix-client/src/local.rs:119-127`

```text
   119      /// Object addresses written so far.
   120      pub locators: Vec<Locator>,
   121  }
   122  
   123  impl Encode for JournalEntry {
   124      fn encode(&self, writer: &mut Writer) {
   125          let mut map = writer.map(6);
   126          self.id.encode(map.key(1));
   127          map.key(2).text(&self.operation);
```

### `crates/fubix-client/src/local.rs:139-153`

```text
   139          map.finish();
   140      }
   141  }
   142  
   143  impl Decode for JournalEntry {
   144      fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
   145          let mut map = reader.map()?;
   146          let id = OperationId::decode(map.key(1)?)?;
   147          let operation = map.key(2)?.text_max(128)?.to_owned();
   148          let phase = Phase::from_code(map.key(3)?.uint()?).ok_or(
   149              fubix_proto::codec::CodecError::Invalid("unknown journal phase"),
   150          )?;
   151          let started_at = Timestamp::decode(map.key(4)?)?;
   152          let capability = map
   153              .key(5)?
```

### `crates/fubix-client/src/local.rs:172-192`

```text
   172      key: SymmetricKey,
   173      poisoned: bool,
   174  }
   175  
   176  /// Re-openable native mutation journal used by a [`crate::Drop`].
   177  ///
   178  /// It retains no open database handle, so ordinary CLI Shelf operations can use
   179  /// the same file between callbacks without lock-order surprises.
   180  #[derive(Debug, Clone)]
   181  pub struct FileMutationJournal {
   182      path: PathBuf,
   183      key: SymmetricKey,
   184      profile: ShelfProfile,
   185      roots: Option<RootKeys>,
   186  }
   187  
   188  impl FileMutationJournal {
   189      /// Describes the encrypted local state that must be updated around CAS.
   190      pub fn new(
   191          path: PathBuf,
   192          key: SymmetricKey,
```

### `crates/fubix-client/src/local.rs:205-213`

```text
   205          LocalStore::open(&self.path, self.key.clone())
   206      }
   207  }
   208  
   209  impl MutationJournal for FileMutationJournal {
   210      fn prepare<'a>(
   211          &'a self,
   212          mutation: &'a PendingMutation,
   213      ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<()>> + 'a>> {
```

### `crates/fubix-client/src/local.rs:241-251`

```text
   241  }
   242  
   243  fn open_mutation(key: &SymmetricKey, sealed: &[u8]) -> Result<PendingMutation> {
   244      let plaintext = aead::open(key, fubix_proto::labels::LOCAL_MUTATION_AAD, sealed)
   245          .map_err(|_| ClientError::LocalState("mutation journal did not decrypt".into()))?;
   246      PendingMutation::from_canonical(&plaintext)
   247          .map_err(|_| ClientError::LocalState("mutation journal is malformed".into()))
   248  }
   249  
   250  impl LocalStore {
   251      /// Opens (or creates) a local store at `path`, encrypted under `key`.
```

### `crates/fubix-client/src/local.rs:257-265`

```text
   257                  .begin_write()
   258                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   259              txn.open_table(STATE)
   260                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   261              txn.open_table(JOURNAL)
   262                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   263              txn.open_table(MUTATIONS)
   264                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   265              txn.commit()
```

### `crates/fubix-client/src/local.rs:304-312`

```text
   304          let sealed = crate::shelf::export(shelf, &self.key)?;
   305          self.write(STATE, SHELF_KEY, &sealed)
   306      }
   307  
   308      /// Persists an exact expected successor before its CAS is sent.
   309      pub fn prepare_mutation(&self, mutation: &PendingMutation) -> Result<()> {
   310          let sealed = seal_mutation(&self.key, mutation)?;
   311          let txn = self
   312              .database
```

### `crates/fubix-client/src/local.rs:339-347`

```text
   339          Ok(())
   340      }
   341  
   342      /// Atomically advances the local Shelf anchor and the mutation phase after
   343      /// CAS acknowledgement.
   344      pub fn anchor_mutation(
   345          &mut self,
   346          mutation: &PendingMutation,
   347          profile: ShelfProfile,
```

### `crates/fubix-client/src/local.rs:457-466`

```text
   457      pub fn begin(
   458          &self,
   459          operation: impl Into<String>,
   460          started_at: Timestamp,
   461      ) -> Result<JournalEntry> {
   462          let entry = JournalEntry {
   463              id: OperationId::random()?,
   464              operation: operation.into(),
   465              phase: Phase::Intended,
   466              started_at,
```

### `crates/fubix-client/src/local.rs:471-492`

```text
   471          Ok(entry)
   472      }
   473  
   474      /// Advances an operation to a later phase.
   475      pub fn advance(&self, entry: &mut JournalEntry, phase: Phase) -> Result<()> {
   476          entry.phase = entry.phase.max(phase);
   477          self.put_entry(entry)
   478      }
   479  
   480      /// Retires a finished operation.
   481      pub fn complete(&self, entry: &JournalEntry) -> Result<()> {
   482          let txn = self
   483              .database
   484              .begin_write()
   485              .map_err(|error| ClientError::LocalState(error.to_string()))?;
   486          {
   487              let mut table = txn
   488                  .open_table(JOURNAL)
   489                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   490              table
   491                  .remove(entry.id.as_bytes())
   492                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
```

### `crates/fubix-client/src/local.rs:496-544`

```text
   496          Ok(())
   497      }
   498  
   499      /// Every operation that did not finish, oldest first.
   500      pub fn pending(&self) -> Result<Vec<JournalEntry>> {
   501          let txn = self
   502              .database
   503              .begin_read()
   504              .map_err(|error| ClientError::LocalState(error.to_string()))?;
   505          let table = txn
   506              .open_table(JOURNAL)
   507              .map_err(|error| ClientError::LocalState(error.to_string()))?;
   508          let mut entries = Vec::new();
   509          for row in table
   510              .iter()
   511              .map_err(|error| ClientError::LocalState(error.to_string()))?
   512          {
   513              let (_, value) = row.map_err(|error| ClientError::LocalState(error.to_string()))?;
   514              let plaintext = aead::open(
   515                  &self.key,
   516                  fubix_proto::labels::LOCAL_JOURNAL_AAD,
   517                  value.value(),
   518              )
   519              .map_err(|_| ClientError::LocalState("journal entry did not decrypt".into()))?;
   520              let entry = JournalEntry::from_canonical(&plaintext)
   521                  .map_err(|_| ClientError::LocalState("journal entry is malformed".into()))?;
   522              entries.push(entry);
   523          }
   524          entries.sort_by_key(|entry| entry.started_at);
   525          Ok(entries)
   526      }
   527  
   528      fn put_entry(&self, entry: &JournalEntry) -> Result<()> {
   529          let sealed = aead::seal(
   530              &self.key,
   531              fubix_proto::labels::LOCAL_JOURNAL_AAD,
   532              &entry.to_canonical(),
   533          )?;
   534          let txn = self
   535              .database
   536              .begin_write()
   537              .map_err(|error| ClientError::LocalState(error.to_string()))?;
   538          {
   539              let mut table = txn
   540                  .open_table(JOURNAL)
   541                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
   542              table
   543                  .insert(entry.id.as_bytes(), sealed.as_slice())
   544                  .map_err(|error| ClientError::LocalState(error.to_string()))?;
```

### `crates/fubix-client/src/local.rs:685-693`

```text
   685          ));
   686          store
   687              .anchor_mutation(&mutation, ShelfProfile::LocalOnly, Some(recovery.roots()))
   688              .unwrap();
   689          // A crash after the Shelf write but before journal cleanup re-enters the
   690          // same boundary. Exact-successor anchoring must be idempotent.
   691          store
   692              .anchor_mutation(&mutation, ShelfProfile::LocalOnly, Some(recovery.roots()))
   693              .unwrap();
```

### `crates/fubix-client/src/local.rs:754-762`

```text
   754      }
   755  
   756      /// §6.2.29: an interrupted creation must remain visible and reachable.
   757      #[test]
   758      fn the_journal_surfaces_an_interrupted_operation() {
   759          let directory = tempfile::tempdir().unwrap();
   760          let store = store(&directory, 1);
   761          assert!(store.pending().unwrap().is_empty());
   762  
```

### `crates/fubix-client/src/local.rs:778-796`

```text
   778          assert!(store.pending().unwrap().is_empty());
   779      }
   780  
   781      #[test]
   782      fn journal_phases_only_move_forwards() {
   783          let directory = tempfile::tempdir().unwrap();
   784          let store = store(&directory, 1);
   785          let mut entry = store.begin("create drop", NOW).unwrap();
   786          store.advance(&mut entry, Phase::HeadWritten).unwrap();
   787          store.advance(&mut entry, Phase::Intended).unwrap();
   788          assert_eq!(entry.phase, Phase::HeadWritten);
   789      }
   790  
   791      #[test]
   792      fn journal_entries_are_encrypted_at_rest() {
   793          let directory = tempfile::tempdir().unwrap();
   794          let store = store(&directory, 1);
   795          let mut entry = store.begin("create drop", NOW).unwrap();
   796          entry.capability = Some("v10/a-very-distinctive-capability".into());
```

### `crates/fubix-client/src/mutation.rs:1-8`

```text
     1  //! Durable mutation intents shared by native and browser clients.
     2  //!
     3  //! A successful compare-and-swap is not a durable client observation.  The
     4  //! service may acknowledge it and later present the predecessor after the
     5  //! client crashes. Every strong-success mutation therefore records the complete
     6  //! canonical signed request and exact expected successor before CAS, then
     7  //! durably anchors that successor before the operation may return success.
     8  
```

### `crates/fubix-client/src/mutation.rs:23-33`

```text
    23  /// Progress of one externally visible mutation.
    24  #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    25  pub enum MutationPhase {
    26      /// The exact signed request and successor are durable, but CAS has not yet
    27      /// been acknowledged.
    28      Prepared = 1,
    29      /// CAS was acknowledged and the successor is in the durable local Shelf.
    30      LocallyAnchored = 2,
    31  }
    32  
    33  impl MutationPhase {
```

### `crates/fubix-client/src/mutation.rs:56-71`

```text
    56      /// Exact successor that must be observed on restart.
    57      pub successor: Checkpoint,
    58      /// Authenticated effective expiry of that successor.
    59      pub expiry: Timestamp,
    60      /// Exact canonical signed CAS request, persisted before its first send.
    61      pub canonical_request: Vec<u8>,
    62      /// Current durable phase.
    63      pub phase: MutationPhase,
    64  }
    65  
    66  impl PendingMutation {
    67      /// Builds the intent that must be persisted before the first CAS send.
    68      pub fn new(
    69          request_nonce: RequestNonce,
    70          operation: impl Into<String>,
    71          capability: &Capability,
```

### `crates/fubix-client/src/mutation.rs:86-101`

```text
    86              phase: MutationPhase::Prepared,
    87          }
    88      }
    89  
    90      /// Verifies that every security-relevant journal field is bound by the
    91      /// exact signed request, then reconstructs the replayable request.
    92      pub fn prepared_request(&self, capability: &Capability) -> Result<PreparedCas> {
    93          if capability.scope != self.scope {
    94              return Err(ClientError::Tampered);
    95          }
    96          let predecessor = self.predecessor.as_ref().ok_or_else(|| {
    97              ClientError::LocalState("Head mutation journal has no predecessor".into())
    98          })?;
    99          let prepared = PreparedCas::from_canonical(&self.canonical_request)?;
   100          let request = prepared.request();
   101          let context = request.request.context;
```

### `crates/fubix-client/src/mutation.rs:153-161`

```text
   153                  .request
   154                  .verify(capability.signing_key()?.verifying_key())
   155          {
   156              return Err(ClientError::LocalState(
   157                  "mutation journal does not match its exact signed CAS request".into(),
   158              ));
   159          }
   160          Ok(prepared)
   161      }
```

### `crates/fubix-client/src/mutation.rs:212-221`

```text
   212      }
   213  }
   214  
   215  /// Durability boundary invoked by [`crate::Drop`] around its exact CAS.
   216  pub trait MutationJournal: core::fmt::Debug {
   217      /// Persists the complete canonical request and exact expected successor
   218      /// before the CAS request is sent.
   219      fn prepare<'a>(
   220          &'a self,
   221          mutation: &'a PendingMutation,
```

### `crates/fubix-client/src/mutation.rs:234-242`

```text
   234          mutation: &'a PendingMutation,
   235      ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>>;
   236  }
   237  
   238  /// Seals a browser's pending mutation set for opaque host persistence.
   239  pub fn export_pending(mutations: &[PendingMutation], key: &SymmetricKey) -> Result<Vec<u8>> {
   240      let mut writer = Writer::with_capacity(1024);
   241      let mut array = writer.array(mutations.len());
   242      for mutation in mutations {
```

### `crates/fubix-client/src/mutation.rs:250-267`

```text
   250      )?)
   251  }
   252  
   253  /// Opens the browser mutation set. Authentication failure is never treated as
   254  /// an empty journal.
   255  pub fn import_pending(sealed: &[u8], key: &SymmetricKey) -> Result<Vec<PendingMutation>> {
   256      let plaintext = aead::open(key, fubix_proto::labels::LOCAL_MUTATION_AAD, sealed)
   257          .map_err(|_| crate::ClientError::LocalState("mutation journal did not decrypt".into()))?;
   258      let mut reader = Reader::new(&plaintext);
   259      let mutations = reader
   260          .array(1024)
   261          .and_then(|array| array.collect(PendingMutation::decode))
   262          .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
   263      reader
   264          .finish()
   265          .map_err(|_| crate::ClientError::LocalState("mutation journal is malformed".into()))?;
   266      Ok(mutations)
   267  }
```

### `crates/fubix-client/src/session.rs:31-39`

```text
    31  
    32  /// One fully signed CAS request together with its exact canonical wire bytes.
    33  ///
    34  /// The canonical bytes, rather than merely the nonce and intended successor,
    35  /// are the unit persisted by the mutation journal and replayed after a crash.
    36  #[derive(Debug, Clone, PartialEq, Eq)]
    37  pub struct PreparedCas {
    38      request: CasRequest,
    39      canonical: Vec<u8>,
```

### `crates/fubix-client/src/session.rs:59-67`

```text
    59              canonical: canonical.to_vec(),
    60          })
    61      }
    62  
    63      /// Exact unpadded canonical bytes to persist before the request is sent.
    64      pub fn canonical(&self) -> &[u8] {
    65          &self.canonical
    66      }
    67  
```

### `crates/fubix-client/src/session.rs:527-535`

```text
   527  ///
   528  /// Natively this runs on a blocking thread: a puzzle at production difficulty is
   529  /// a deployment-selected amount of BLAKE3 CPU work per attempt, and running it on an
   530  /// async worker would stall every task sharing that thread. On the web there is
   531  /// one thread and the host is expected to have called this from a worker.
   532  #[cfg(not(target_family = "wasm"))]
   533  async fn solve_admission(
   534      challenge: pow::Challenge,
   535      budget: u64,
```

### `crates/fubix-client/src/shelf.rs:9-17`

```text
     9  //! and the interface names which is in force:
    10  //!
    11  //! | Profile | Recovery on a clean device | What the service learns |
    12  //! |---|---|---|
    13  //! | [`ShelfProfile::Ephemeral`] | none — the link is the only way back | nothing |
    14  //! | [`ShelfProfile::LocalOnly`] | from an encrypted export you made | nothing |
    15  //! | [`ShelfProfile::Recoverable`] | from the Recovery Key alone | the shape of a recovery scan |
    16  //!
    17  //! # What sharding does and does not buy
```

### `crates/fubix-client/src/shelf.rs:264-272`

```text
   264                  absolute_max_expiry: head.absolute_max_expiry,
   265                  checkpoint,
   266                  recovery_checkpoints: Vec::new(),
   267                  freshness: if head.witnesses.is_empty() {
   268                      CheckpointFreshness::RollbackAnchored
   269                  } else {
   270                      CheckpointFreshness::WitnessAnchored
   271                  },
   272              }
```

### `crates/fubix-client/src/shelf.rs:307-315`

```text
   307      }
   308  
   309      /// Updates the local checkpoint after observing a Head.
   310      ///
   311      /// This is the record that makes a rollback detectable (§5.2.3): a service
   312      /// that later serves an older generation contradicts a value this device has
   313      /// already written down.
   314      pub fn observe(
   315          &mut self,
```

### `crates/fubix-client/src/shelf.rs:364-372`

```text
   364          }
   365          Ok(())
   366      }
   367  
   368      /// Checks rollback/witness metadata before the caller authenticates exact
   369      /// ancestry through the authorization chain.
   370      pub(crate) fn verify_checkpoint_floor(
   371          head: &HeadState,
   372          manifest: Digest,
```

### `crates/fubix-client/src/shelf.rs:456-464`

```text
   456      /// Folds a descriptor in without overwriting a newer local checkpoint.
   457      ///
   458      /// Used when merging a recovered Shelf into a live one: the recovered copy
   459      /// may be older than what this device has already seen, and a checkpoint that
   460      /// moved backwards would disarm the rollback check that depends on it.
   461      pub fn merge_entry(&mut self, mut incoming: CatalogDescriptor) -> Result<()> {
   462          validate_descriptor_authorities(&incoming)?;
   463          incoming
   464              .recovery_checkpoints
```

### `crates/fubix-client/src/shelf.rs:705-717`

```text
   705                      .map_or_else(Vec::new, |entry| entry.recovery_checkpoints.clone()),
   706                  freshness: if preserve_current {
   707                      existing
   708                          .as_ref()
   709                          .map_or(CheckpointFreshness::RollbackAnchored, |entry| {
   710                              entry.freshness
   711                          })
   712                  } else if mutation.successor.witness_tree_heads.is_empty() {
   713                      CheckpointFreshness::RollbackAnchored
   714                  } else {
   715                      CheckpointFreshness::WitnessAnchored
   716                  },
   717              },
```

### `crates/fubix-client/src/shelf.rs:972-980`

```text
   972          }
   973          #[cfg(target_family = "wasm")]
   974          {
   975              // One thread, no runtime, and still concurrent: `join_all` polls a
   976              // bounded batch together, so the host issues that many requests at
   977              // once. A scan is thousands of round trips; serialising them turns a
   978              // core requirement into a minute of waiting.
   979              let addresses: Vec<SlotAddress> = SlotAddress::recovery_scan(now).collect();
   980              for window in addresses.chunks(RECOVERY_CONCURRENCY) {
```

### `crates/fubix-client/src/shelf.rs:1491-1499`

```text
  1491              Err(ClientError::Verification(_))
  1492          ));
  1493      }
  1494  
  1495      /// §5.2.3: a local checkpoint is what makes a rollback detectable.
  1496      #[test]
  1497      fn raw_checkpoint_updates_cannot_assert_unproved_forward_ancestry() {
  1498          let recovery = RecoveryKey::generate().unwrap();
  1499          let mut shelf = Shelf::recoverable(&recovery);
```

### `crates/fubix-client/src/shelf.rs:1503-1516`

```text
  1503          let manifest = head.checkpoint_digest();
  1504          shelf.entries.get_mut(&capability.scope).unwrap().checkpoint =
  1505              Some(Shelf::checkpoint(&head, manifest, NOW));
  1506  
  1507          let mut rolled_back = head.clone();
  1508          rolled_back.generation = 4;
  1509          let error = shelf
  1510              .observe(
  1511                  &rolled_back,
  1512                  rolled_back.checkpoint_digest(),
  1513                  capability.scope,
  1514                  NOW,
  1515              )
  1516              .unwrap_err();
```

### `crates/fubix-client/src/shelf.rs:1586-1594`

```text
  1586              capability.scope
  1587          );
  1588          assert_eq!(
  1589              imported.dirty, shelf.dirty,
  1590              "the exact dirty-slot journal must survive restart"
  1591          );
  1592  
  1593          // §6.2.19: a corrupted export is an error, never an empty Shelf.
  1594          let mut corrupted = exported.clone();
```

### `crates/fubix-client/src/status.rs:7-15`

```text
     7  //! statement that cannot be dismissed.
     8  //!
     9  //! The seven are separate because §18.1 says they are: content confidentiality,
    10  //! at-rest unlinkability, live unlinkability, source-address privacy,
    11  //! access-pattern privacy, rollback consistency, and transcript deniability are
    12  //! independent, and none implies another. A panel that collapses them into one
    13  //! indicator is not a simplification; it is a false statement.
    14  
    15  use core::fmt;
```

### `crates/fubix-client/src/status.rs:29-37`

```text
    29      /// Code delivered by the application origin on each load.
    30      ///
    31      /// `R-CLIENT-01`: this mode explicitly trusts the origin. An origin that can
    32      /// serve code can serve code that exports keys and fragments, and no header,
    33      /// pinning scheme, or service worker changes that. Service-worker persistence
    34      /// in particular is *not* an origin-independent root of trust (`R-CLIENT-03`,
    35      /// §5.2.4): the worker's own update fetch does not route through the worker.
    36      BrowserOrigin,
    37      /// An installed, signed bundle.
```

### `crates/fubix-client/src/status.rs:42-50`

```text
    42      /// A native binary without verified release provenance.
    43      NativeUnverified,
    44      /// A signed, reproducible native binary.
    45      ///
    46      /// `R-CLIENT-02`: the only profile that addresses an actively hostile origin.
    47      SignedNative,
    48  }
    49  
    50  impl ClientIntegrity {
```

### `crates/fubix-client/src/status.rs:63-78`

```text
    63                  "a native client with no verified release signature or reproducible-build \
    64                   attestation; it avoids live web-origin replacement but its provenance is unverified"
    65              }
    66              Self::SignedNative => {
    67                  "a signed, reproducible native client; the only profile that resists a hostile \
    68                   application origin"
    69              }
    70          }
    71      }
    72  
    73      /// Whether this profile resists an actively hostile origin.
    74      pub const fn resists_hostile_origin(self) -> bool {
    75          matches!(self, Self::SignedNative)
    76      }
    77  }
    78  
```

### `crates/fubix-client/src/status.rs:92-100`

```text
    92      /// What this profile costs and what it buys.
    93      pub const fn statement(self) -> &'static str {
    94          match self {
    95              Self::Ephemeral => {
    96                  "no Shelf: the link is the only way back to this Drop, and losing it is final"
    97              }
    98              Self::LocalOnly => {
    99                  "local Shelf only: the service holds no catalog; recovery on a clean device \
   100                   requires the encrypted export you made"
```

### `crates/fubix-client/src/status.rs:115-123`

```text
   115  /// Whether an independent consistency witness is in use (§13.3).
   116  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   117  #[non_exhaustive]
   118  pub enum WitnessState {
   119      /// No witness. Rollback and equivocation are detectable only against a local
   120      /// checkpoint, and only for state this device has seen before.
   121      None,
   122      /// A local checkpoint exists from a previous visit.
   123      LocalCheckpoint {
```

### `crates/fubix-client/src/status.rs:151-175`

```text
   151      /// What this state does and does not detect.
   152      pub const fn statement(self) -> &'static str {
   153          match self {
   154              Self::None => {
   155                  "no rollback protection: a service could serve you an older version of this Drop \
   156                   and nothing here would notice"
   157              }
   158              Self::LocalCheckpoint { .. } => {
   159                  "local checkpoint: a version older than the one this device already saw is \
   160                   detected; a fork shown only to someone else is not"
   161              }
   162              Self::ApplicationOperated { .. } => {
   163                  "application-operated witness: it detects accidental rollback but shares the \
   164                   service operator's trust boundary and is not independent evidence"
   165              }
   166              Self::SinglePinned { .. } => {
   167                  "one pinned independent witness: rollback against its prior view is detectable; \
   168                   one operator can still withhold service or equivocate until gossip exposes it"
   169              }
   170              Self::IndependentQuorum { .. } => {
   171                  "independent witness quorum: rollback or split views require compromising the \
   172                   configured threshold; disagreement or outage is shown as a failure, not success"
   173              }
   174          }
   175      }
```

### `crates/fubix-client/src/status.rs:198-206`

```text
   198      /// How the client reaches the service.
   199      pub network: NetworkProfile,
   200      /// How the Shelf is recovered.
   201      pub shelf: ShelfProfile,
   202      /// Whether rollback is detectable.
   203      pub witness: WitnessState,
   204      /// How edits are attributed.
   205      pub attribution: AttributionMode,
   206      /// What this capability may do.
```

### `crates/fubix-client/src/status.rs:280-288`

```text
   280              },
   281              StatusRow {
   282                  label: "history",
   283                  value: match self.witness {
   284                      WitnessState::None => "no rollback protection".into(),
   285                      WitnessState::LocalCheckpoint { generation, .. } => {
   286                          format!("local checkpoint at generation {generation}")
   287                      }
   288                      WitnessState::ApplicationOperated { tree_size } => {
```

### `crates/fubix-client/src/status.rs:464-480`

```text
   464      /// §5.1.3: the browser profile must say that it trusts its origin.
   465      #[test]
   466      fn the_browser_profile_states_that_it_trusts_the_origin() {
   467          let panel = state(ClientIntegrity::BrowserOrigin, NetworkProfile::Direct);
   468          assert!(!panel.client_integrity.resists_hostile_origin());
   469          assert!(panel.honesty_statement().contains("compelled"));
   470          assert!(panel.honesty_statement().contains("reveals your keys"));
   471      }
   472  
   473      #[test]
   474      fn the_native_profile_still_states_its_limits() {
   475          let panel = state(ClientIntegrity::NativeUnverified, NetworkProfile::Onion);
   476          assert!(!panel.client_integrity.resists_hostile_origin());
   477          let statement = panel.honesty_statement();
   478          assert!(statement.contains("provenance"));
   479          assert!(statement.contains("sees when you connect"));
   480      }
```

## Protocol-v10 model workflow

### `.github/workflows/fubix-v10-journal-model.yml:1-5`

```text
     1  name: FUBIX v10 journal-state model
     2  
     3  on:
     4    push:
     5    pull_request:
```

### `.github/workflows/fubix-v10-journal-model.yml:15-26`

```text
    15        - uses: actions/checkout@v4
    16        - uses: actions/setup-python@v5
    17          with:
    18            python-version: "3.12"
    19        - name: Execute protocol-v10 false-rejection model
    20          run: |
    21            set -euo pipefail
    22            output="$(python3 formal/fubix_v10_false_rejection_journal_model.py)"
    23            printf '%s\n' "$output"
    24            grep -Fq 'server committed successor: True' <<<"$output"
    25            grep -Fq 'vulnerable journal retained: False' <<<"$output"
    26            grep -Fq 'fixed journal retained after rejection: True' <<<"$output"
```

### `.github/workflows/security.yml:41-59`

```text
    41            cargo test --locked --workspace --all-targets --all-features
    42            cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
    43            RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
    44  
    45        - name: Execute and compare the v10 security model
    46          run: |
    47            ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v10-model-output.txt"
    48            diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v10-model-output.txt"
    49            ./scripts/verify-tla-model.sh
    50  
    51        - name: Execute the proof-carrying authorization model
    52          run: |
    53            sudo apt-get update
    54            sudo apt-get install -y --no-install-recommends ocaml-nox gcc make
    55            ./scripts/verify-proverif-model.sh
    56  
    57        - name: Exercise offline release trust enforcement
    58          run: |
    59            ./scripts/test-release-verification.py
```

### `crates/fubix-client/src/local.rs:763-777`

```text
   763          let mut entry = store.begin("create drop", NOW).unwrap();
   764          assert_eq!(entry.phase, Phase::Intended);
   765          entry.locators.push(Locator::from_bytes([1; 32]));
   766          store.advance(&mut entry, Phase::ObjectsWritten).unwrap();
   767          entry.capability = Some("v10/abc".into());
   768          store.advance(&mut entry, Phase::HeadWritten).unwrap();
   769  
   770          let pending = store.pending().unwrap();
   771          assert_eq!(pending.len(), 1);
   772          assert_eq!(pending[0].phase, Phase::HeadWritten);
   773          assert_eq!(pending[0].capability.as_deref(), Some("v10/abc"));
   774          assert!(pending[0].phase.left_something_reachable());
   775          assert!(pending[0].phase.recovery().contains("link is recorded"));
   776  
   777          store.complete(&entry).unwrap();
```

### `crates/fubix-client/src/local.rs:792-807`

```text
   792      fn journal_entries_are_encrypted_at_rest() {
   793          let directory = tempfile::tempdir().unwrap();
   794          let store = store(&directory, 1);
   795          let mut entry = store.begin("create drop", NOW).unwrap();
   796          entry.capability = Some("v10/a-very-distinctive-capability".into());
   797          store.advance(&mut entry, Phase::HeadWritten).unwrap();
   798          drop(store);
   799  
   800          let raw = std::fs::read(directory.path().join("state.redb")).unwrap();
   801          assert!(
   802              !raw.windows(31)
   803                  .any(|window| window == b"v10/a-very-distinctive-capabilit"),
   804              "a capability link appeared in plaintext on disk"
   805          );
   806      }
   807  
```

### `crates/fubix-client/src/status.rs:1-9`

```text
     1  //! The security-state panel (§5.1.7).
     2  //!
     3  //! §5.1.7 requires the interface to expose the *actual* authority and residual
     4  //! risk rather than a generic lock icon, and §7 forbids representing any profile
     5  //! with the word "secure". This module is the model behind that panel: seven
     6  //! named properties, each with a value and a plain-language consequence, and one
     7  //! statement that cannot be dismissed.
     8  //!
     9  //! The seven are separate because §18.1 says they are: content confidentiality,
```

### `crates/fubix-client/tests/protocol.rs:385-393`

```text
   385      )
   386      .to_read_only(0)
   387      .unwrap();
   388  
   389      // Model a writer/server coalition: it knows the shared locator and current
   390      // content material, but not the creator's authority seed. It publishes a
   391      // complete, self-consistent replacement Drop under its own signing key at
   392      // the same deterministic Head address.
   393      let writer = DropSecrets::generate().unwrap();
```

### `crates/fubix-client/tests/protocol.rs:626-634`

```text
   626      });
   627      // Writing the forked head is an ordinary compare-and-swap.
   628      let _ = forked;
   629  
   630      // The merge path is exercised directly on the document model, which is where
   631      // the loss would occur.
   632      let merged = fubix_client::drop::merge_documents(&[
   633          (left, document("left")),
   634          (right, document("right")),
```

### `crates/fubix-client/tests/protocol.rs:814-822`

```text
   814          "prior content remains readable"
   815      );
   816  }
   817  
   818  /// v10 keeps storage authorization independent from content attribution: every
   819  /// attribution mode still installs a dual-signed, pairwise-scoped API Grant and
   820  /// can perform an authenticated edit.
   821  #[tokio::test]
   822  async fn delegated_edits_work_in_every_attribution_mode() {
```

### `crates/fubix-client/tests/protocol.rs:1024-1032`

```text
  1024      assert_eq!(reopened.history().len(), 1);
  1025      assert_eq!(reopened.document().unwrap(), document("repaired"));
  1026  }
  1027  
  1028  /// Binary regression for the v10 repair-rollback model. A stale predecessor
  1029  /// below the highest local/witnessed checkpoint is rejected while the client is
  1030  /// still read-only; the same authenticated anchors permit repair once storage
  1031  /// serves the current Head, and are committed into the repair certificate.
  1032  #[tokio::test]
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:1-5`

```text
     1  # FUBIX Protocol v10 Post-Remediation Security Review and Corrected Source Disposition
     2  
     3  ## Executive determination
     4  
     5  The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:8-16`

```text
     8  
     9  1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
    10  2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
    11  3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
    12  4. continuous integration still referenced the protocol-v9 executable model from a protocol-v10 tree.
    13  
    14  The accompanying corrected source tree repairs these implementation defects. It is an integration candidate, not a production approval. Clean-device latest-state freshness, browser-origin authenticity, server-idempotency retention, and independently operated witness trust remain system-level deployment requirements.
    15  
    16  ## Scope
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:21-35`

```text
    21  - local Shelf checkpoint advancement;
    22  - browser/WASM persistence bridging;
    23  - capability handling during reconciliation;
    24  - request-bound server idempotency assumptions;
    25  - executable protocol-model selection in continuous integration;
    26  - supplied security disposition and test claims;
    27  - checked-in WebAssembly artifact identity and repository working state.
    28  
    29  No primitive break was established in XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the canonical request encoding.
    30  
    31  ## Threat model used for this review
    32  
    33  The service is assumed capable of:
    34  
    35  - committing a valid request and returning an arbitrary syntactically valid response;
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:178-197`

```text
   178  Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.
   179  
   180  The browser host implementation must define what “durable” means for its storage backend. Merely resolving a JavaScript promise before the IndexedDB transaction commits is insufficient.
   181  
   182  ## F10R-04 — Protocol-v10 CI executed or labelled a protocol-v9 model
   183  
   184  **Severity:** Medium  
   185  **Class:** assurance correspondence
   186  
   187  A successful executable model is relevant only if the continuous-integration workflow executes the model corresponding to the implementation under review.
   188  
   189  The submitted v10 tree retained stale v9 model references. That creates a false assurance signal: the workflow can remain green while protocol-v10 state-machine changes are absent from the exercised model.
   190  
   191  ### Correction
   192  
   193  The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:
   194  
   195  - service commit plus `Accepted`;
   196  - service commit plus false `Rejected`;
   197  - exact predecessor replay;
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:250-258`

```text
   250  4. **Crash recoverability:** termination at every boundary leaves sufficient state to determine or preserve ambiguity.
   251  5. **Fork resistance:** a higher generation is not accepted merely because its integer is larger.
   252  6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
   253  7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
   254  8. **Model correspondence:** the workflow invokes the protocol-v10 model rather than an inherited v9 model.
   255  
   256  # Residual risks and unresolved deployment obligations
   257  
   258  ## R10-01 — Clean-device recovery freshness remains externally anchored
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:346-354`

```text
   346  | Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
   347  | Browser persistence callback rejects | No network mutation is sent. |
   348  | Browser terminates after host commit acknowledgement | Journal remains recoverable. |
   349  | Same request ID with changed command | Uniform rejection with no side effect. |
   350  | CI model selection | Protocol-v10 model and false-rejection regression execute. |
   351  
   352  # Complexity
   353  
   354  Let:
```

### `docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md:391-410`

```text
   391  - structural ZIP validation;
   392  - repository identity and working-tree inspection;
   393  - source-level tracing of native and browser mutation paths;
   394  - exact-request and journal-lifecycle review;
   395  - executable false-rejection model;
   396  - JavaScript, Python, and shell syntax checks where tooling was present;
   397  - WebAssembly header and SHA-256 inspection;
   398  - Rust, Clippy, rustdoc, audit, deny, and repository-model execution where the local toolchain permitted.
   399  
   400  The submitted claim of 500 passing tests remains a supplied result unless the independent command log records a successful local rerun.
   401  
   402  # Self-red-team result
   403  
   404  The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.
   405  
   406  The correction deliberately does **not** treat ordinary rejection as a terminal state. This can retain a journal longer after a genuine non-commit, but that is the correct fail-closed result under a malicious-service model. Availability inconvenience is preferable to silently discarding the only evidence of a possibly committed successor.
   407  
   408  No production approval is issued. Promotion requires:
   409  
   410  1. independent review of the corrected source delta;
```

### `docs/FUBIX-v10-POSTREVIEW-CI-CORRECTIONS.md:1-7`

```text
     1  # Protocol v10 CI-model corrections
     2  
     3  - `.github/workflows/security.yml`: `docs/fubix-v9-executable-model-output.txt` → `docs/fubix-v10-executable-model-output.txt` (path)
     4  - `.github/workflows/security.yml`: `./formal/fubix-v9-executable-model.py` → `./formal/fubix-v10-executable-model.py` (path)
     5  - `.github/workflows/security.yml`: `      - name: Execute and compare the v9 security model` → `      - name: Execute and compare the v10 security model` (label)
     6  - `.github/workflows/security.yml`: `          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v9-model-output.txt"` → `          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v10-model-output.txt"` (label)
     7  - `.github/workflows/security.yml`: `          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v9-model-output.txt"` → `          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v10-model-output.txt"` (label)
```

### `docs/FUBIX-v10-SECURITY-DISPOSITION.md:1-7`

```text
     1  # Protocol v10 review dispositions
     2  
     3  The supplied v9 review artifacts are retained unchanged. Protocol v10 is an
     4  incompatible remediation boundary.
     5  
     6  | Finding | Disposition |
     7  |---|---|
```

### `docs/FUBIX-v10-SECURITY-DISPOSITION.md:17-25`

```text
    17  | F9-10 | Closed: purge is named as shredding and controller deletion authenticates without traversing purged semantic history. |
    18  | F9-11 | Closed: releases use the allowlisted clean committed `git archive` export; operational databases are prohibited. |
    19  | F9-12 | Closed: recovery-share output describes the fail-closed threshold, set, index, and key-commitment checks. |
    20  
    21  ## Disposition of the supplied v10 review
    22  
    23  The supplied review evidence is retained unchanged. Its proposed patch and
    24  modified-path archive contain no source changes, and its Rust logs record that
    25  `cargo` was unavailable; closure therefore rests on the independently
```

### `docs/FUBIX-v4-SECURITY-DISPOSITION.md:1-9`

```text
     1  # Protocol v4 security disposition
     2  
     3  This document disposes the findings in `fubix-v3-security-review.md` against the
     4  v4 implementation. The original review, static-evidence annex, and vulnerable
     5  model remain unchanged as historical inputs.
     6  
     7  ## Finding disposition
     8  
     9  | Finding | Disposition | Enforced evidence |
```

### `docs/FUBIX-v4-SECURITY-DISPOSITION.md:14-22`

```text
    14  | F3-04 child expiry divergence | Closed in v4 | all child fetches gate on the current live Head; create expiry cannot exceed current effective expiry; shorten/create authorization serializes on the Head shard; expiry/tombstone rules forbid resurrection |
    15  | F3-05 arbitrary Persona | Closed for the specified attack | root and delegated Grants bind a countersigned Persona; audit Revision signs scope, Grant commitment and parent manifest/generation; exact Grant/Persona/`APPEND` equality is required; server child authorization requires that Grant live at the parent manifest; rotation requires a new countersigned Grant |
    16  | F3-06 artifact provenance | Mechanism implemented; production custody/run evidence still required | pinned toolchain, deterministic staging, two isolated CI rebuilds and byte comparison, canonical all-asset manifest, exact header inventory, SBOM attestations, detached offline Ed25519 signing and downgrade-aware verification |
    17  | F3-07 witness independence | Protocol mechanism implemented; external deployment still required | exact manifest witness anchor, up to eight receipts, 2-of-N hardened policy floor, per-key consistency roots in encrypted Shelf state/recovery, cross-signed release-authorized rotation, gossip split-root detection, precise non-independence caveat |
    18  | F3-08 distributed semantics | Normative relation and executable model implemented; external formal-tool runs still required | `PROTOCOL-v4.md`, finite adversarial Python model, TLA+ state model/config, ProVerif correspondence model, transactional race regressions |
    19  
    20  ## Release-gate status
    21  
    22  | Gate | Source/test status | Production status |
```

### `docs/FUBIX-v4-SECURITY-DISPOSITION.md:27-39`

```text
    27  | RG-04 expiry | Pass | Verify database backup/replica serving path also uses the live anchor gate |
    28  | RG-05 attribution | Pass | Independent protocol review still required for product claims |
    29  | RG-06 rollback/witness | Code pass | Blocked until at least two genuinely independent operators and out-of-band pins are provisioned |
    30  | RG-07 artifact integrity | Local double-rebuild, signing, downgrade, and verification passes; CI definition present | Blocked until two published rebuild logs match and the offline release key/policy is independently distributed |
    31  | Formal gate | Python finite model pass; TLA+/ProVerif inputs present | Blocked until TLC and ProVerif/Tamarin runs and logs are independently reproduced |
    32  
    33  ## Verification evidence from this remediation
    34  
    35  The committed v4 state-model output is:
    36  
    37  ```text
    38  aggregate splice candidates rejected: 62
    39  child authorization states checked: 48 (2 accepted)
```

### `docs/FUBIX-v5-SECURITY-DISPOSITION.md:10-18`

```text
    10  | F4-02 no readable post-rotation state | Implemented | Rotation writes and atomically selects a manifest-bound full snapshot; current-epoch-only end-to-end reader test. |
    11  | F4-03 historical epoch/visibility bricking | Implemented | Revision history floor, per-object epoch verification, visibility floor/baseline, and full-root replay across the old chain. |
    12  | F4-04 Visibility not Grant/Persona bound | Implemented | Scope, epoch, Grant commitment, parent manifest/generation and time-source fields plus `verify_authorized` and exact ChildContext checks. |
    13  | F4-05 clear anchor linkage | Accepted explicit leakage | README, client security panel, server/store docs, and protocol leakage budget state that the service can group one Drop's children. Removing it requires a different architecture. |
    14  | F4-06 incomplete formal models | Implemented locally; independent/ProVerif runs pending | New executable, TLA+, and ProVerif v5 models cover nonce, purge, cutover, visibility, revocation, and malicious serving. Python is compared in CI; the checksum-pinned bounded TLC config completed 1,324,934 generated/92,490 distinct states with no violation. ProVerif and independent runs remain pending. |
    15  | F4-07 weak Shamir identifiers/commitments | Implemented | Share v3: 128-bit split ID, 256-bit commitment, three Bech32m lines, 128-bit whole-envelope checksum, substitution/mixing tests. |
    16  | F4-08 no independent release trust root | Verifier implemented; deployment blocked | Multi-operator offline signature threshold and monotonic verifier ship. Independent key custody, publication, matching rebuilders, and update-channel enforcement require external operators. |
    17  | F4-09 no independent witness deployment | UI/protocol implemented; deployment blocked | UI distinguishes application, single pin, and quorum. Proof/quorum/gossip code exists. Independent operators and out-of-band pins are not present in this repository. |
    18  | F4-10 unbounded rotation vs 64 epoch keys | Implemented | Current-state links carry one epoch; cutovers compact history; explicit maximum epoch is 65,535. |
```

### `docs/FUBIX-v5-SECURITY-DISPOSITION.md:40-48`

```text
    40  
    41  The remediated protocol-v5 workspace passed 442 locked Rust tests, strict
    42  all-target/all-feature Clippy, formatting, RustSec audit of 291 locked
    43  dependencies, and cargo-deny advisory/license/source policy. Four offline
    44  release-verifier regressions passed. The executable security model matched its
    45  committed output, and the bounded TLC run completed 1,324,934 generated states
    46  (92,490 distinct, depth 10) without an invariant violation.
    47  
    48  The release WebAssembly built with exactly the `fubix::host_random` host import.
```

### `docs/FUBIX-v6-SECURITY-DISPOSITION.md:13-21`

```text
    13  | F5-05 Grant semantic mismatch | Implemented | Exact version, Drop target/wrapped scope, attribution, current epoch, parent, grantor Persona/signature, recipient acceptance/time, rights, depth, and validity checks. |
    14  | F5-06 authority/cache divergence | Implemented | Signed manifest commits to the canonical clear ACL; every non-root entry is rederived from a complete envelope; fetch reconstructs private cache from the verified ACL; genesis ghost authorities rejected. |
    15  | F5-07 unbounded traversal denial | Implemented as finite protocol budget | Store monotonically limits Revision/Visibility authorizations to 2,048 per Drop; client traversal uses the same bound; object 2,049 is rejected. |
    16  | F5-08 release mutable-path mixing | Implemented | Descriptor-relative no-follow reads, one manifest snapshot, private owned asset/trust snapshots, and same-snapshot monotonic state; six regressions include continuous manifest swapping and symlink refusal. |
    17  | F5-09 narrow formal models | Implemented locally; independent execution pending | v6 Python/TLA+/ProVerif models accept arbitrary authorized messages and express exact transition, persistence, envelope, ACL, cache-divergence, cutover, and budget properties. Python output matches; local TLC exhausted 176,998,901 generated / 698,648 distinct states, depth 10, without violation. ProVerif is unexecuted locally. |
    18  | F5-10 hostile keyfile costs/non-atomic writes | Implemented | Closed KDF profile, 256 MiB/3-pass desktop Argon2id, no-follow regular-file reads, 0600 create-new temporary, fsync/atomic rename/directory fsync, cleanup; unknown-profile and symlink tests. |
    19  | F5-11 unused `TRANSFER` | Removed | Right bit, masks, iteration, and claims removed; authority changes use signed delegation/revocation only. |
    20  | F5-12 weak public PoW | Public profile blocked; defense-in-depth strengthened | Default baseline raised to 20, exact size adds up to eight bits, size is challenge-bound, concurrency reduced to 64. Non-loopback listeners are rejected until global budgets and one-use admission exist. Reverse-proxy exposure remains expressly unsupported. |
    21  | F5-13 unused GrantEnvelope | Implemented | Complete countersigned Grant bodies are public content-addressed immutable children; exact envelope permits gate delegation; clean fetch retrieves and verifies every chain element. |
```

### `docs/FUBIX-v6-SECURITY-DISPOSITION.md:47-55`

```text
    47  the expected `fubix::host_random` import. A real Chromium session loaded under
    48  the served CSP, created and reopened a v6 Drop, scrubbed the capability fragment,
    49  and emitted no console errors.
    50  
    51  The checked-in finite model matches its output. The final pinned TLC 1.8.0 run
    52  exhausted 176,998,901 generated / 698,648 distinct states at depth 10 without a
    53  safety violation. ProVerif was unavailable and remains unexecuted. All results
    54  above are local engineering checks and must not be presented as independent
    55  review, publication, custody, or operator evidence.
```

### `docs/FUBIX-v7-SECURITY-DISPOSITION.md:12-20`

```text
    12  
    13  The critical semantic split and the high-severity Grant, resource, and active
    14  deletion defects have code-level v7 corrections and dynamic regressions. The
    15  repository remains **not approved for public or sensitive deployment**. A
    16  signed exact deletion receipt, independent model execution/audit, independent
    17  release builders and trust roots, witness operation, global capacity controls,
    18  and reviewed deployment/retention policy remain open.
    19  
    20  ## Finding matrix
```

### `docs/FUBIX-v7-SECURITY-DISPOSITION.md:24-36`

```text
    24  | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, and damaged-history repair/reopen tests |
    25  | F6-02 — Grant acceptance does not prove Invitation/API consent | **Resolved in v7.** Complete signed Invitation evidence is embedded. Acceptance binds the exact offer/Invitation/fresh scoped key/time and requires separately domain-separated Invitation-key and scoped-key proofs; Audit adds Persona evidence. Future issue/accept times are rejected and installation requires a live, bounded-lifetime Invitation. | signature-role tamper, future-time, expiry, offer-binding, and chain tests |
    26  | F6-03 — non-Audit delegation is impossible | **Resolved in v7.** Store authorization is scoped-API based and Persona presence is mode-specific. | delegated create/install/edit/reopen over all three modes |
    27  | F6-04 — public authorship/delegation graph conflicts with anonymity claims | **Claim corrected; metadata remains an accepted limitation.** Mode names and UI describe content evidence only. The protocol explicitly discloses that the service sees per-Drop topology and scoped Grant/API publishers. Strong server-side authorship deniability is not claimed. | `AttributionMode`, CLI/web rendering, README and `PROTOCOL-v7.md` |
    28  | F6-05 — reusable Invitation creates a cross-Drop identity | **Resolved for the bounded Invitation/Drop lifetime in v7.** Pairwise API authority is derived after scope/offer discovery; a global claim permits exact retry and rejects another Grant/Drop; installation requires the Invitation to remain live and its note is documented public. | cross-Drop reuse, expired preaccepted install, and lifetime-bound tests; executable v7 model |
    29  | F6-06 — abandoned authorization permanently consumes history | **Resolved in v7.** Pending and committed history are separate; permits expire after ten minutes; only semantic CAS commits history; delegated writers cannot consume the controller reserve. | collector logic, quota/reserve tests, executable v7 model |
    30  | F6-07 — unbounded non-history child storage and certificate spam | **Resolved at the Drop/Grant boundary in v7.** Object/byte/pending quotas cover every child kind, and one transactional active transition reservation is allowed per semantic child. Global operator capacity remains a deployment gate. | store counters/inventory, quota tests, transition-reservation test |
    31  | F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also invalidates removed-child permits. A signed receipt and backup/replica proof remain open. | deletion, purge-permit, crash-fence, and locator-collision regressions; executable/TLA+ models |
    32  | F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
    33  | F6-10 — unbounded keyfile reads and secret residue | **Substantially resolved; ancestor ownership remains an explicit assumption.** Reads are capped at 4 KiB; sensitive CLI, normalized-passphrase, decoded-file, and opened-plaintext buffers zeroize; final symlinks/unsafe modes are rejected; safe atomic writes never chmod an existing shared parent. The code does not prove ownership of every ancestor. | oversized, unsafe-mode, symlink, shared-parent, and secret-handling tests |
    34  | F6-11 — Visibility hash/signature domain reuse | **Resolved by the incompatible v7 domain cutover.** Child hashing, Revision/Visibility signatures and group attestations, all Grant proof roles, derivations, hashes, and AEAD contexts use purpose-specific labels in one complete uniqueness/suffix-tested registry. | `labels.rs`; label inventory and tests |
    35  
    36  ## Release-gate disposition
```

### `docs/FUBIX-v7-SECURITY-DISPOSITION.md:56-68`

```text
    56    with warnings denied passed.
    57  - `cargo audit --deny warnings` found no advisories; `cargo deny --locked check`
    58    passed advisories, bans, licenses, and sources (with informational duplicate
    59    dependency warnings).
    60  - Executable v7 model output matches
    61    `docs/fubix-v7-executable-model-output.txt`.
    62  - Bounded TLC run: 339,584,091 generated, 48,639,900 distinct, depth 33, no
    63    invariant violation.
    64  - The v6 evidence manifest and all three supplied adversarial-model transcripts
    65    still match exactly; all six release-policy regressions passed.
    66  - The rebuilt checked-in WASM is 1,127,971 bytes, has SHA-256
    67    `7b7a1668a8fe24c0f48e1015ab5b0afe50ecb71166e987b38b770df9026e098e`,
    68    and imports only `fubix::host_random`; the real-Chrome end-to-end run passed
```

### `docs/FUBIX-v8-SECURITY-DISPOSITION.md:20-33`

```text
    20  ## Finding matrix
    21  
    22  | Finding | v8 disposition | Primary evidence |
    23  |---|---|---|
    24  | F7-01 — stale-child epoch substitution | **Resolved in code.** `ChildSemantic` is the epoch authority; header decoding cross-checks it. Permits, persisted semantics, transition, current manifest, and control state must have the exact current epoch and lineage before CAS. Rotation advances both and atomically quarantines prior-lineage permits. | `v8_rejects_the_pre_v8_child_epoch_substitution_shape`; `honest_store_rejects_a_stale_child_after_epoch_rotation`; executable model |
    25  | F7-02 — transition-authority laundering | **Resolved in code.** Every Head mutation has a persisted, consumed, operation-authorized `HeadAuthorization` binding exact signed predecessor/successor manifests, both policy commitments, the full predecessor ACL, required right, Grant/key/ancestry/validity/revocation, semantic transition, and monotonic epochs. Every capability and delegated delivery preserves the creator's genesis-authority pin; clients replay to that exact root independently of semantic history. | `an_editor_signature_cannot_launder_a_controller_only_repair`; `a_clean_reader_rejects_a_writer_substituted_genesis`; invalid expiry/revocation/ancestor/stale-policy tests; ProVerif source |
    26  | F7-03 — repair is not a permit invalidation barrier | **Resolved in code.** Selection lineage exists in every required object and store record. Repair and rotation advance the lineage and quarantine every unconsumed prior-lineage permit and reservation in the same transaction as Head CAS. Persisted old children cannot be ordinarily selected. | `repair_atomically_quarantines_every_prior_lineage_permit`; historical-import integration test; TLA+ model |
    27  | F7-04 — repair can legitimize rollback | **Resolved for the anchored API; explicitly classified otherwise.** Safe repair verifies local, authenticated trusted-device, and independently witnessed checkpoints against the served predecessor before signing and commits the exact evidence/range. A separate API is named unanchored destructive recovery. | `anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing`; `RepairEvidence`; witness consistency verification |
    28  | F7-05 — witness and release assurances depend on trust roots | **The code/claim boundary is explicit; independent roots remain open.** Release manifests cover every staged asset, encode protocol 8, reject downgrade/same-version substitution, support offline distinct-key threshold policy, and are compared across isolated CI rebuilds. Witness receipts require pinned keys and consistency. Same-administration CI and repository pins are not called independent. | release-policy regressions; canonical manifest verification; SHA-pinned CI; README and protocol boundary |
    29  | F7-06 — formal models omit the attacks | **Model scope corrected; independent validation remains open.** The executable model independently varies every adversarial dimension listed by the review. TLA+ covers repair/permit races and checkpoint floors. ProVerif covers proof-carrying authorization correspondence. Python, bounded TLC, and checksum-pinned ProVerif 2.05 completed locally. | v8 Python/TLA+/ProVerif sources and checked outputs |
    30  | F7-07 — clear metadata reveals membership/authority | **Requirement conflict accepted and product claims corrected.** Documentation distinguishes plaintext confidentiality, cross-Drop unlinkability, within-Drop graph visibility, source anonymity, access-pattern privacy, content attribution, and server-visible API authority. | README security table; `PROTOCOL-v8.md` metadata boundary |
    31  
    32  ## Required-v8 action trace
    33  
```

### `docs/FUBIX-v8-SECURITY-DISPOSITION.md:40-48`

```text
    40  | Verifiable predecessor-manifest chain | Exact signed predecessor and successor in every linked authorization proof; clean-client replay to the capability-pinned genesis authority |
    41  | Historical rights/policy verification | Full canonical predecessor `ServerAuthority` set plus commitments, validity, revocation, ancestry, attenuation, required right, policy/revocation epochs |
    42  | Highest-known repair floor | `RepairAnchors` verification before safe repair signing; exact classified checkpoints in `RepairEvidence` |
    43  | Explicit quarantine range/import | Signed interval and quarantined transition; controller-only fresh `HeadHistoricalImport` snapshot |
    44  | Expanded formal adversary | v8 executable model, TLA+ state model, and ProVerif authorization model |
    45  | Compiled regressions for four supplied exploits | Epoch substitution, authority laundering, repair permit invalidation, and withheld-checkpoint repair tests |
    46  | Hard v7 incompatibility | Protocol/wire/object/label/link/endpoint/local-state/store/release namespaces are v8; pre-v8 stores and objects fail closed |
    47  
    48  ## Clean-client requirement trace
```

### `docs/FUBIX-v8-SECURITY-DISPOSITION.md:64-80`

```text
    64  provide an external time/append-only anchor.
    65  
    66  ## Formal evidence and limits
    67  
    68  - The executable v8 model evaluates 147,456 independently generated candidate
    69    states, accepts 64 at the service predicate, and asserts
    70    `ServerAccepted && GenesisPinned => CleanClientAccepted`, explicit rejection
    71    of substituted genesis, authorization at the exact predecessor,
    72    epoch/lineage equality, repair invalidation, and checkpoint reconciliation.
    73  - Checksum-pinned TLC 1.8.0 completed: 61,524,957 generated states, 27,766
    74    distinct states, depth 10, zero queued, no error.
    75  - Checksum-pinned ProVerif 2.05 proves both supplied proof-carrying
    76    authorization correspondence queries; its private `pinnedGenesisKey` models
    77    the capability trust anchor, and exact result lines are checked in.
    78  - The compiled Rust regression suite exercises all four supplied v7 exploit
    79    shapes plus a complete writer/server genesis-substitution Drop.
    80  
```

### `docs/FUBIX-v8-SECURITY-DISPOSITION.md:86-94`

```text
    86  - `cargo audit --deny warnings` reports no vulnerability; `cargo deny --locked
    87    check` passes advisories, bans, licenses, and sources. Its duplicate-version
    88    trees are informational.
    89  - The supplied 11-file v7 review manifest remains byte-exact. All four supplied
    90    v7 models and the v8 executable model reproduce their checked outputs exactly;
    91    all six offline release-policy regressions pass.
    92  - The checked browser WASM is 1,208,956 bytes with SHA-256
    93    `99a5a14b5db09b1c309016233e11cc6500049f40681263e5b3df5732e77c5f63`
    94    and imports only `fubix::host_random`. Real Chrome completed create,
```

### `docs/FUBIX-v8-SECURITY-DISPOSITION.md:110-118`

```text
   110  
   111  - independent protocol and implementation audit;
   112  - independently operated witnesses and separately distributed pins;
   113  - independently controlled offline release keys and published matching rebuilds;
   114  - independent execution/review of the formal models, including ProVerif or
   115    Tamarin;
   116  - reviewed TLS, reverse proxy, logging, backup, retention, and incident policy;
   117  - global storage/egress budgets and abuse controls for a public listener;
   118  - optional Tor/onion/OHTTP or other source-address privacy layer;
```

### `docs/FUBIX-v9-SECURITY-DISPOSITION.md:10-21`

```text
    10  |---|---|---|
    11  | F8-01 — historical policy laundering/root substitution | Resolved by exact predecessor and successor authority vectors, typed Grant/revocation evidence, canonical root/tree validation, and one shared protocol predicate used by store and client proof replay. | `HeadAuthorization`, `PolicyTransitionEvidence`, `policy_transition_valid`; policy-laundering regressions |
    12  | F8-02 — higher-generation checkpoint fork | Resolved by exact generation/manifest/policy matching in the authenticated authorization ancestry for open, refresh, Shelf advancement, anchored repair, and later repair readers. Witness observations cannot override ancestry. | `authenticate_authorization_chain`, `observe_authenticated`, repair-evidence ancestry checks; fork regressions |
    13  | F8-03 — authorization-chain liveness mismatch | Resolved with the separate 4096-proof constant enforced by store admission and client replay. The per-Grant object limit is also 4096. | `MAX_AUTHORIZATION_PROOFS`, authorization child budget, boundary regressions |
    14  | F8-04 — formal models overstate or omit implementation behavior | Replaced with v9 models for exact mutable policies, explicit fork graphs/checkpoints/witnesses, proof quotas, malicious selection, and stepwise non-root authorization evidence. | v9 Python, TLA+, and ProVerif sources and checked outputs |
    15  | F8-05 — release source provenance | Resolved as a release control: only clean committed `HEAD` is accepted; manifest v2 binds commit, tree, repository, workflow hash, toolchain, epoch, protocol, package, and assets. This reviewable working-tree handoff is not release-eligible until committed. | staging and release-verification regressions |
    16  | F8-06 — archive hygiene | Resolved by an allowlisted clean committed-source exporter based on `git archive HEAD`; unexpected roots are excluded and committed cache/database paths are refused. | `scripts/export-source.sh` and export regressions |
    17  
    18  Protocol v9 remains pre-audit software. Successful local checks establish only
    19  that the checked source and finite models meet these acceptance gates; they do
    20  not create independent review, witness governance, release-key independence, or
    21  production operational assurance.
```

### `docs/IMPLEMENTATION.md:1-43`

```text
     1  # Protocol v10 implementation map
     2  
     3  This document describes the source currently in this workspace. Earlier
     4  protocol and review artifacts remain historical evidence. The disposition of
     5  every v9 finding is recorded in
     6  [`FUBIX-v10-SECURITY-DISPOSITION.md`](FUBIX-v10-SECURITY-DISPOSITION.md); the
     7  normative security transition is [`PROTOCOL-v10.md`](PROTOCOL-v10.md).
     8  
     9  ## Load-bearing invariants
    10  
    11  | Invariant | Enforcement | Regression evidence |
    12  |---|---|---|
    13  | Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. Recovery validates every binding; replays identical bytes only at the exact predecessor; finalizes an exact successor or authenticated descendant; and preserves unavailable, corrupt, or forked intents. Local anchoring is idempotent, one pending Head mutation per Drop is enforced transactionally, and publication/post-publish persistence precede visible success. | exact-byte predecessor replay; exact-successor, descendant, fork, unavailable, corrupt-journal, and double-anchor crash regressions; browser host-ack ordering; executable model |
    14  | Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
    15  | Child epoch has one authority | `ChildSemantic.key_epoch` is authenticated and the enclosing header must match. Store CAS compares persisted semantics, permit, transition, current manifest, and control state. | pre-v10 substitution decode test; honest-store stale-child-after-rotation test |
    16  | Selection lineage is exact | Head state/manifest, child semantics/body, permits, inventory, reservations, transition, and authorization intent all carry the lineage. Ordinary operations require equality; Rotation and Repair advance exactly once. | store lineage tests; executable and TLA+ models |
    17  | Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
    18  | Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
    19  | Clean clients do not trust server history authorization | `Capability.genesis_authority` is preserved by read attenuation and countersigned Grant delivery. `verify_authorization_chain` follows every proof below semantic Repair/Historical Import boundaries to that exact root signer and checks nondecreasing declared times. | client open/reopen suite; laundering and substituted-genesis regressions |
    20  | Manifest deltas are operation-exact | `manifest_delta_valid` permits only the cells and policy/epoch counters assigned to each closed `AuthorizedOperation`. | authorization unit suite and store transition tests |
    21  | Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
    22  | Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
    23  | Unanchored repair makes no rollback claim | Separate `open_for_unanchored_destructive_recovery` and `repair_unanchored_destructive` APIs; the safe `repair` method is unavailable without anchors. | damaged-history recovery integration tests |
    24  | Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
    25  | Public/private topology cannot disagree | Revision and Visibility topology exists in authenticated `ChildSemantic`; dedicated open paths reconstruct and cross-check the encrypted object. | semantic mismatch and transition relation tests |
    26  | One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
    27  | Every reachable tip set remains escapable | `MAX_PARENTS == MAX_HEADS == 32`; Merge and Rotation require every current tip as parent. | exact 32-tip merge and rotation tests |
    28  | Grant evidence proves scoped recipient consent | Complete signed Invitation, grantor offer, Invitation-key proof, fresh scoped-key proof, bounded times, one-use claim, and optional Audit Persona evidence are verified. | Grant signature-role, expiry, reuse, and chain tests |
    29  | There is one authoritative policy view | Every Head commits the canonical service ACL; every non-root entry names verified persisted Grant evidence. Policy and revocation epochs are signed and operation-monotonic. | authority commitment, ghost-authority, revocation, and proof tests |
    30  | Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v10 executable model |
    31  | Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
    32  | Releases bind immutable source | Staging requires clean committed `HEAD`; manifest v2 binds commit, tree, repository, workflow hash, toolchain, epoch, versions, and assets. Source export allowlists roots from `git archive HEAD` and refuses committed caches/databases. | release-policy and clean-export regressions |
    33  | Whole-Drop deletion is inventory-driven | Delete freezes creates, consumes authoritative inventory, cancels permits/reservations, fences cross-shard locators, and buries Head only after counters and inventory are empty. | deletion, purge, tombstone, collision, and model tests |
    34  | Purge cannot finalize Head state | Purge uses its own signed multi-chunk operation and never calls Head mutation completion. Pending Head intents are reconciled while opening, before purge begins. | CLI purge boundary regression; executable model |
    35  | Populated legacy state is never reinterpreted | Protocol, endpoint, envelope, link, local-state, release-manifest, store-schema, and cryptographic-domain namespaces are v10. | schema, label uniqueness/suffix, envelope/link, and release tests |
    36  
    37  ## Protocol and deployment truth
    38  
    39  - `PROTOCOL_VERSION` and the store schema are 10. Pre-v10 links, objects,
    40    requests, local state, release manifests, and populated stores are rejected;
    41    no automatic migration exists.
    42  - The service sees the control anchor, exact within-Drop membership and public
    43    topology, current selections, scoped authority graph, coarse times, and
```

### `docs/IMPLEMENTATION.md:53-63`

```text
    53    implemented or remotely provable.
    54  - Browser code trusts its origin on every load. Native release verification is
    55    meaningful only with independently distributed policy and offline key
    56    custody. Same-administration CI rebuild jobs are not independent trust roots.
    57  - The executable v10 model output is checked byte-for-byte. Checksum-pinned TLC
    58    1.8.0 exhausts 2,878,987 generated / 281,424 distinct states at depth 23 with no
    59    error. Checksum-pinned ProVerif 2.05 proves both v10 correspondence queries;
    60    neither result is inherited from v9.
    61  
    62  ## Operational requirements outside unit tests
    63  
```

### `docs/PROTOCOL-v10.md:1-10`

```text
     1  # Fubix protocol v10 security transition contract
     2  
     3  Protocol v10 is an incompatible cutover from v9. Protocol code points, wire
     4  endpoints, capability fragments, cryptographic domains, local browser state,
     5  the store schema, package versions, and release manifests all use v10
     6  namespaces. A pre-v10 Drop is never reinterpreted as v10; plaintext can enter only
     7  through an explicit controller-authorized fresh import.
     8  
     9  This transition incorporates every finding in the supplied v9 adversarial
    10  review. The archived review and its executable attacks remain unchanged as
```

### `docs/PROTOCOL-v10.md:134-142`

```text
   134  
   135  Wall-clock validity remains an honest-storage-clock assumption: signatures
   136  authenticate the stated interval but cannot prove real-world time or stop a
   137  Byzantine service from backdating its local acceptance decision. Native and web
   138  security panels state this limitation; protocol v10 makes no end-to-end time
   139  claim.
   140  
   141  ## Grant and stewardship scope
   142  
```

### `docs/PROTOCOL-v10.md:149-157`

```text
   149  parent envelope to both native steps with `--parent <parent-grant>`; the offer is
   150  made through that parent's delegate link, and installation verifies the complete
   151  parent-child attenuation before publishing the new Head.
   152  
   153  Grants target a single `DropScope`. Protocol v10 deliberately has no account,
   154  Recovery-Key, or Shelf-steward Grant and makes no stewardship claim. A future
   155  stewardship protocol requires a distinct encrypted feed/snapshot and separate
   156  keys; it must never clone the Recovery Key or be inferred from Drop Grants.
   157  
```

### `docs/PROTOCOL-v10.md:184-200`

```text
   184  enter the source release.
   185  
   186  ## Formal scope and evidence boundary
   187  
   188  The v10 executable model enumerates crash cuts and the repaired mutation,
   189  recovery, freshness, catalog-merge/clock, quota, Grant-install, pruning, and
   190  post-purge deletion rules. `FubixV10.tla` exhausts a branchable manifest graph
   191  with prepared mutations, atomic local anchoring, publication-before-success,
   192  retained exact checkpoints, and unproved recovery rejection. The v10 ProVerif
   193  model uses the actual stepwise trust shape: historical manifests are signed by
   194  their operation authorizers and delegation evidence is countersigned by the
   195  grantor and delegate; it does not assume the root directly signs every proof.
   196  
   197  These models are bounded abstractions, not proofs of the Rust implementation.
   198  The checked Rust regressions, model-output diffs, release tests, and independent
   199  tool runs are separate gates. Independent witness and release trust roots still
   200  have to be distributed outside the service/repository administration boundary.
```

### `docs/PROTOCOL-v4.md:164-179`

```text
   164  an offline trust root obtained outside that origin, monotonic local version
   165  state, and successful signature plus asset verification before importing a
   166  capability.
   167  
   168  ## 8. Executable and symbolic models
   169  
   170  - `docs/fubix-v4-state-model.py` exhaustively checks the bounded splice,
   171    child-authority, Persona, expiry, and race cases and has committed output.
   172  - `formal/FubixV4.tla` specifies the aggregate transition/child-create relation
   173    and safety invariants; `formal/FubixV4.cfg` supplies a finite state space.
   174  - `formal/fubix-v4-auth.pv` states child-storage and Grant/Persona correspondence
   175    queries in a Dolev–Yao model.
   176  
   177  The Python model is executed in this repository's verification. TLC and ProVerif
   178  results must not be claimed until those external tools are installed and their
   179  logs are published.
```

### `docs/PROTOCOL-v5.md:167-186`

```text
   167  at the same version, and durably advances monotonic local state. CI reproducibility
   168  does not itself create independent builders, key custody, or an update channel;
   169  those remain publication/deployment gates.
   170  
   171  ## 11. Models and evidence
   172  
   173  - `formal/fubix-v5-executable-model.py` covers every command field, nonce
   174    confusion, durable deletion, scoped/root cutover views, visibility binding,
   175    revocation, and malicious rollback; committed output is in
   176    `docs/fubix-v5-executable-model-output.txt`.
   177  - `formal/FubixV5.tla` / `formal/FubixV5.cfg` model the corresponding finite
   178    state and invariants.
   179  - `formal/fubix-v5-auth.pv` states exact-replay, delete-authorization, cutover,
   180    and Visibility Grant/Persona correspondence queries.
   181  
   182  The Python model is locally executable and compared in CI. A checksum-pinned
   183  local TLC run exhausts the finite config; its result and bounds are recorded in
   184  `docs/fubix-v5-tlc-output.txt`. ProVerif has not been executed here. None of
   185  these local results is presented as an independent audit; independent runners
   186  must publish their tool versions, inputs, and logs before release assurance can
```

### `docs/PROTOCOL-v6.md:138-152`

```text
   138  global storage/egress budgets, anonymous one-use or prepaid blind admission, and
   139  representative device/attacker benchmarks exist. PoW alone is never presented
   140  as the missing public-deployment gate.
   141  
   142  ## 11. Models and assurance limits
   143  
   144  - `formal/fubix-v6-executable-model.py` injects arbitrary authorized child and
   145    pointer messages, validates edit/branch/merge/rotate/visibility relations,
   146    cutover visibility behavior, ACL/cache divergence, envelope requirements,
   147    and the history budget. Its output is checked in.
   148  - `formal/FubixV6.tla` models the same arbitrary-message boundary and safety
   149    invariants. The pinned local TLC run exhausted 176,998,901 generated and
   150    698,648 distinct states at depth 10 without violation.
   151  - `formal/fubix-v6-auth.pv` states exact child persistence/transition and Grant
   152    countersign/envelope/authority correspondence queries. ProVerif was not
```

### `docs/PROTOCOL-v7.md:165-173`

```text
   165  compromised with the user's authority remains out of scope.
   166  
   167  ## 9. Formal correspondence and assurance
   168  
   169  `formal/fubix-v7-executable-model.py` covers independent private/public semantic
   170  claims, repair, abandoned reservations, quotas/reserves, dual Grant acceptance,
   171  Invitation time gates and reuse, observed-Head semantic binding, crash-safe
   172  expiry fencing, all attribution modes, and inventory deletion. Its checked-in
   173  output is compared exactly.
```

### `docs/PROTOCOL-v7.md:181-189`

```text
   181  executions and retained tool versions/logs remain release requirements.
   182  
   183  ## 10. Assurance boundary
   184  
   185  Passing repository tests and local models is not an independent audit. Public
   186  or sensitive deployment additionally requires independent protocol review,
   187  reproducible artifact evidence, offline trust-root custody, independent witness
   188  operators, reviewed TLS/logging/backup retention, global storage/egress control,
   189  and an explicit source-address privacy design.
```

### `docs/PROTOCOL-v8.md:167-191`

```text
   167  separately operated and pinned witnesses.
   168  
   169  ## 8. Formal and verification correspondence
   170  
   171  `formal/fubix-v8-executable-model.py` independently varies child and transition
   172  epochs, permit/current lineages, operation/signer rights, predecessor presence,
   173  historical/current policy, policy and revocation epochs, witness state, and
   174  genesis-pin agreement. It checks both decisive implications from the v7 review
   175  and rejects a self-consistent substituted genesis over 147,456 candidates.
   176  
   177  `formal/FubixV8.tla` models permit issuance, rotation, repair invalidation,
   178  authorization state, and checkpoint reconciliation. Its checksum-pinned TLC
   179  configuration completed locally with 61,524,957 generated states, 27,766
   180  distinct states, depth 10, and no invariant violation.
   181  `formal/fubix-v8-auth.pv` expresses proof-carrying authorization
   182  correspondences, with its private `pinnedGenesisKey` representing the authority
   183  distributed in the capability before server state is trusted. Checksum-pinned
   184  ProVerif 2.05 proves both supplied queries; the exact result lines are checked
   185  into `fubix-v8-proverif-output.txt`.
   186  
   187  These bounded models and repository tests are regression evidence. They are
   188  not an independent audit or proof that an artifact deployed by an operator was
   189  built from this source.
   190  
   191  ## 9. Remaining deployment gates
```

### `docs/PROTOCOL-v9.md:76-92`

```text
    76  enter the source release.
    77  
    78  ## Formal scope and evidence boundary
    79  
    80  The v9 executable model includes exact mutable policy states, illegal temporary
    81  policy/root replacement, explicit manifest forks, exact checkpoints, a witness
    82  that observes both branches, and store/client proof-quota agreement.
    83  `FubixV9.tla` models policy steps, a branchable manifest graph, retained exact
    84  anchors, supplemental witnesses, and the shared proof bound. The v9 ProVerif
    85  model uses the actual stepwise trust shape: historical manifests are signed by
    86  their operation authorizers and delegation evidence is countersigned by the
    87  grantor and delegate; it does not assume the root directly signs every proof.
    88  
    89  These models are bounded abstractions, not proofs of the Rust implementation.
    90  The checked Rust regressions, model-output diffs, release tests, and independent
    91  tool runs are separate gates. Independent witness and release trust roots still
    92  have to be distributed outside the service/repository administration boundary.
```

### `docs/asd13-v5-static-evidence.md:15-23`

```text
    15  
    16  ## Verification boundary
    17  
    18  - Rust/Cargo were absent. An isolated Rust 1.90 installation could not be downloaded because DNS/network access was unavailable. Rust tests, Clippy, Miri, fuzzers, RustSec, cargo-deny, and a source rebuild of the shipped WebAssembly therefore remain unverified in this review environment.
    19  - JavaScript syntax, Python byte-compilation, shell syntax, WebAssembly magic/version, release-verifier regressions, and the executable protocol model were checked independently.
    20  - Source contains 439 `#[test]`/`#[tokio::test]` attributes and zero `proptest!` sites. The repository claims 442 locked tests; that claim could not be independently executed.
    21  
    22  ### Release-verifier regression execution
    23  
```

### `docs/asd13-v5-static-evidence.md:32-52`

```text
    32  
    33  OK
    34  ```
    35  
    36  ### Executable model execution
    37  
    38  ```text
    39  commitment fields covered: 20/20; same-nonce mutations rejected: 19/19
    40  foreign delete after accepted nonce: rejected; victim present
    41  epoch cutover: scoped loaded 2 current objects; root loaded all 3
    42  visibility: floor snapshot preserved; Grant/Persona/context mutations rejected
    43  revocation: revoked Grant cannot authorize a later child or event
    44  malicious server: pinned rollback detected; clean-client rollback remains external (clean_client_detects=False)
    45  RESULT: all modeled v5 safety invariants hold
    46  ```
    47  
    48  The executable-model output byte-matched `docs/fubix-v5-executable-model-output.txt`.
    49  
    50  ## Load-bearing source extracts
    51  
    52  ### `crates/fubix-store/src/engine.rs:736-839` — Head transition accepts selection shape without binding the selected digest to a stored revision or its parents
```

### `docs/asd13-v5-static-evidence.md:1520-1528`

```text
  1520    1573 |     }
  1521    1574 |     Ok((head, stored.payload))
  1522  ```
  1523  
  1524  ### `formal/FubixV5.tla:76-149` — Formal model creates only honest children whose parents equal the current Head set
  1525  
  1526  ```tla
  1527      76 | CreateChild ==
  1528      77 |   \E object \in Objects, grant \in Grants:
```

### `docs/asd13-v5-static-evidence.md:2217-2238`

```text
  2217     122 |     challenge.satisfied_by(&challenge.evaluate(solution.nonce))
  2218     123 | }
  2219  ```
  2220  
  2221  ## Executable review models
  2222  
  2223  ### `history-pruning`
  2224  
  2225  ```text
  2226  v5 vulnerable model
  2227  missing selected digest accepted by HeadEdit shape: True
  2228  clean reader can traverse missing selection: False
  2229  parentless reset accepted after genesis: True
  2230  reachable after reset: ['reset']
  2231  silently unreachable prior history: ['r0', 'r1', 'r2']
  2232  merge selecting revision that omits a live branch accepted by shape: True
  2233  
  2234  request-bound transition-permit model
  2235  missing selection accepted: False
  2236  parentless reset accepted: False
  2237  exact one-tip successor accepted: True
  2238  exact all-tip merge accepted: True
```

### `docs/asd13-v5-static-evidence.md:2241-2261`

```text
  2241  
  2242  ### `liveness`
  2243  
  2244  ```text
  2245  v5 branch-limit model
  2246  HeadState accepts 17 heads: True
  2247  honest edit can parent all 17: False
  2248  honest merge can parent all 17: False
  2249  epoch cutover can parent all 17: False
  2250  
  2251  v5 post-cutover visibility model
  2252  full-root owner may target old-r1: True
  2253  current-epoch scoped client has old-r1: False
  2254  current scoped loader accepts valid event: False
  2255  loader with authenticated prior-history membership accepts: True
  2256  
  2257  v5 traversal-bound model
  2258  clean client opens 4096 revisions: True
  2259  clean client opens 4097 revisions: False
  2260  ```
  2261  
```

### `docs/asd2-v7-static-evidence.md:21-42`

```text
    21  | `python_version` | 0 |
    22  | `rustc_version` | 127 |
    23  | `cargo_version` | 127 |
    24  | `py_compile:docs/fubix-nonce-reuse-probe.py` | 0 |
    25  | `py_compile:docs/fubix-v3-head-splice-model.py` | 0 |
    26  | `py_compile:docs/fubix-v4-epoch-visibility-model.py` | 0 |
    27  | `py_compile:docs/fubix-v4-nonce-confusion-model.py` | 0 |
    28  | `py_compile:docs/fubix-v4-state-model.py` | 0 |
    29  | `py_compile:docs/fubix-v5-authority-divergence-model.py` | 0 |
    30  | `py_compile:docs/fubix-v5-history-pruning-model.py` | 0 |
    31  | `py_compile:docs/fubix-v5-liveness-model.py` | 0 |
    32  | `py_compile:docs/fubix-v5-release-quorum-toctou-model.py` | 0 |
    33  | `py_compile:docs/fubix-v6-grant-evidence-model.py` | 0 |
    34  | `py_compile:docs/fubix-v6-resource-deletion-model.py` | 0 |
    35  | `py_compile:docs/fubix-v6-transition-semantic-mismatch-model.py` | 0 |
    36  | `py_compile:formal/fubix-v5-executable-model.py` | 0 |
    37  | `py_compile:formal/fubix-v6-executable-model.py` | 0 |
    38  | `py_compile:formal/fubix-v7-executable-model.py` | 0 |
    39  | `py_compile:scripts/test-release-verification.py` | 0 |
    40  | `py_compile:scripts/verify-release.py` | 0 |
    41  | `py_compile:scripts/verify-trusted-release.py` | 0 |
    42  | `py_compile:scripts/write-release-manifest.py` | 0 |
```

### `docs/asd2-v7-static-evidence.md:47-69`

```text
    47  | `bash_n:scripts/build-web.sh` | 0 |
    48  | `bash_n:scripts/reproducible-build.sh` | 0 |
    49  | `bash_n:scripts/sign-release.sh` | 0 |
    50  | `bash_n:scripts/stage-release.sh` | 0 |
    51  | `bash_n:scripts/verify-tla-model.sh` | 0 |
    52  | `execute:docs/fubix-v3-head-splice-model.py` | 0 |
    53  | `execute:docs/fubix-v4-epoch-visibility-model.py` | 0 |
    54  | `execute:docs/fubix-v4-nonce-confusion-model.py` | 0 |
    55  | `execute:docs/fubix-v4-state-model.py` | 0 |
    56  | `execute:docs/fubix-v5-authority-divergence-model.py` | 0 |
    57  | `execute:docs/fubix-v5-history-pruning-model.py` | 0 |
    58  | `execute:docs/fubix-v5-liveness-model.py` | 0 |
    59  | `execute:docs/fubix-v5-release-quorum-toctou-model.py` | 0 |
    60  | `execute:docs/fubix-v6-grant-evidence-model.py` | 0 |
    61  | `execute:docs/fubix-v6-resource-deletion-model.py` | 0 |
    62  | `execute:docs/fubix-v6-transition-semantic-mismatch-model.py` | 0 |
    63  | `execute:formal/fubix-v5-executable-model.py` | 0 |
    64  | `execute:formal/fubix-v6-executable-model.py` | 0 |
    65  | `execute:formal/fubix-v7-executable-model.py` | 0 |
    66  | `execute:scripts/verify-release.py` | 1 |
    67  | `execute:scripts/verify-trusted-release.py` | 1 |
    68  
    69  Complete command output: `fubix-v7-verification-command-output.txt`.
```

### `docs/asd2-v7-static-evidence.md:369-377`

```text
   369    2618:             };
   370    2619:             permit.history_reserved = false;
   371  ```
   372  
   373  #### `formal/fubix-v7-executable-model.py:330`
   374  
   375  ```text
   376     327:         "repair", "repair", repair, repair, "repair-transition", controller=True, now=4
   377     328:     )
```

### `docs/asd2-v7-static-evidence.md:545-555`

```text
   545      13: | Semantic Head pointers name exact durable children | A semantic CAS consumes one persisted semantic-child permit and one persisted `HeadTransition` permit. Except for controller-only repair, the public child's parents/predecessor must exactly equal the Head tips observed when its permit was issued. The certificate binds before/after tips, visibility relation, predecessor manifest/generation, Grant, epoch, public semantic digest, and complete sealed-object digest. | transition relation, impossible-parent, arbitrary-pointer, exact-child, stale-state, and rollback tests |
   546      14: | One semantic child cannot fund certificate spam | A transactional reservation permits only one active transition nonce per semantic child. It is removed on successful CAS, cancellation, expiry, or whole-Drop deletion. | `one_semantic_child_has_only_one_active_transition_reservation` |
   547      15: | A controller can recover without endorsing corrupt history | `Drop::open_for_repair` authenticates the Head, ACL, and controller authority without traversing selected history and exposes only the Head plus a consuming repair operation. `HeadRepair` then installs a parentless snapshot, resets visibility, replaces rotation state with an explicit quarantined floor, and stops subsequent verification at that certificate. | damaged-history repair/reopen; repair after visibility plus rotation; read-only rejection |
   548      16: | Every reachable tip set remains escapable | `MAX_PARENTS == MAX_HEADS == 32`; merge and rotation require every current tip as a parent. | exact 32-tip merge and rotation tests |
   549      17: | History and child storage are resource-bounded | Pending permits expire after 10 minutes. Committed and pending history are separate. Drop, Grant, byte, object, and pending-permit ceilings are enforced before persistence. Delegates cannot consume controller reserves. A refused target write is cancelled immediately; after a crash, an expired cross-shard create remains in a durable outbox/inventory state until its target has an anchor-specific fence, even when another Drop occupies the locator. | quota/reserve unit tests; crash-safe and foreign-collision permit collection; large-history integration test; executable/TLA+ models |
   550      18: | Delegation proves the Invitation holder accepted | Each Grant embeds the complete signed Invitation. The offer is signed by the current Grant API key. Separately domain-separated acceptance proofs come from the Invitation API key and a fresh pairwise Drop-scoped API key; Audit additionally requires a Persona signature. Issue/accept times cannot be future-dated, Invitation lifetime is bounded, and installation requires the Invitation to remain live. | signature-role tamper, future-time, lifetime, expired-install, and Grant-chain tests |
   551      19: | Invitations are one-use and non-global API identities | Pairwise authority is derived after scope/offer discovery. A globally sharded Invitation claim accepts exact retry but rejects a different Drop or Grant until expiry. Invitation notes are explicitly public. | `an_invitation_cannot_be_reused_across_drops`; executable v7 model |
   552      20: | Every attribution mode is operational and honestly bounded | API authorization is mode-neutral. Audit signs content with a Persona; Group Content Ambiguous uses a forgeable read-key-holder tag; Content Unattributed carries no content attestation. The service still sees the scoped Grant/API publisher in all modes. | delegated edit/reopen test over all three modes; mode-confusion and UI tests |
   553  ```
   554  
   555  #### `docs/fubix-v2-security-review.md:474`
```

### `docs/asd2-v7-static-evidence.md:617-626`

```text
   617      24: | F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, and damaged-history repair/reopen tests |
   618      25: | F6-02 — Grant acceptance does not prove Invitation/API consent | **Resolved in v7.** Complete signed Invitation evidence is embedded. Acceptance binds the exact offer/Invitation/fresh scoped key/time and requires separately domain-separated Invitation-key and scoped-key proofs; Audit adds Persona evidence. Future issue/accept times are rejected and installation requires a live, bounded-lifetime Invitation. | signature-role tamper, future-time, expiry, offer-binding, and chain tests |
   619      26: | F6-03 — non-Audit delegation is impossible | **Resolved in v7.** Store authorization is scoped-API based and Persona presence is mode-specific. | delegated create/install/edit/reopen over all three modes |
   620      27: | F6-04 — public authorship/delegation graph conflicts with anonymity claims | **Claim corrected; metadata remains an accepted limitation.** Mode names and UI describe content evidence only. The protocol explicitly discloses that the service sees per-Drop topology and scoped Grant/API publishers. Strong server-side authorship deniability is not claimed. | `AttributionMode`, CLI/web rendering, README and `PROTOCOL-v7.md` |
   621      28: | F6-05 — reusable Invitation creates a cross-Drop identity | **Resolved for the bounded Invitation/Drop lifetime in v7.** Pairwise API authority is derived after scope/offer discovery; a global claim permits exact retry and rejects another Grant/Drop; installation requires the Invitation to remain live and its note is documented public. | cross-Drop reuse, expired preaccepted install, and lifetime-bound tests; executable v7 model |
   622      29: | F6-06 — abandoned authorization permanently consumes history | **Resolved in v7.** Pending and committed history are separate; permits expire after ten minutes; only semantic CAS commits history; delegated writers cannot consume the controller reserve. | collector logic, quota/reserve tests, executable v7 model |
   623  ```
   624  
   625  ### transition certificates and signatures
   626  
```

### `docs/asd2-v7-static-evidence.md:1209-1217`

```text
  1209      13: | Semantic Head pointers name exact durable children | A semantic CAS consumes one persisted semantic-child permit and one persisted `HeadTransition` permit. Except for controller-only repair, the public child's parents/predecessor must exactly equal the Head tips observed when its permit was issued. The certificate binds before/after tips, visibility relation, predecessor manifest/generation, Grant, epoch, public semantic digest, and complete sealed-object digest. | transition relation, impossible-parent, arbitrary-pointer, exact-child, stale-state, and rollback tests |
  1210      14: | One semantic child cannot fund certificate spam | A transactional reservation permits only one active transition nonce per semantic child. It is removed on successful CAS, cancellation, expiry, or whole-Drop deletion. | `one_semantic_child_has_only_one_active_transition_reservation` |
  1211      15: | A controller can recover without endorsing corrupt history | `Drop::open_for_repair` authenticates the Head, ACL, and controller authority without traversing selected history and exposes only the Head plus a consuming repair operation. `HeadRepair` then installs a parentless snapshot, resets visibility, replaces rotation state with an explicit quarantined floor, and stops subsequent verification at that certificate. | damaged-history repair/reopen; repair after visibility plus rotation; read-only rejection |
  1212      16: | Every reachable tip set remains escapable | `MAX_PARENTS == MAX_HEADS == 32`; merge and rotation require every current tip as a parent. | exact 32-tip merge and rotation tests |
  1213      17: | History and child storage are resource-bounded | Pending permits expire after 10 minutes. Committed and pending history are separate. Drop, Grant, byte, object, and pending-permit ceilings are enforced before persistence. Delegates cannot consume controller reserves. A refused target write is cancelled immediately; after a crash, an expired cross-shard create remains in a durable outbox/inventory state until its target has an anchor-specific fence, even when another Drop occupies the locator. | quota/reserve unit tests; crash-safe and foreign-collision permit collection; large-history integration test; executable/TLA+ models |
  1214      18: | Delegation proves the Invitation holder accepted | Each Grant embeds the complete signed Invitation. The offer is signed by the current Grant API key. Separately domain-separated acceptance proofs come from the Invitation API key and a fresh pairwise Drop-scoped API key; Audit additionally requires a Persona signature. Issue/accept times cannot be future-dated, Invitation lifetime is bounded, and installation requires the Invitation to remain live. | signature-role tamper, future-time, lifetime, expired-install, and Grant-chain tests |
  1215  ```
  1216  
  1217  #### `docs/xyy-v6-static-evidence.md:184`
```

### `docs/asd2-v7-static-evidence.md:1465-1473`

```text
  1465     733: ControllerReserve ==> DelegateCannotExhaustAllCapacity
  1466     734: ```
  1467  ```
  1468  
  1469  #### `docs/fubix-v6-transition-semantic-mismatch-model.py:43`
  1470  
  1471  ```text
  1472      40: 
  1473      41: 
```

### `docs/asd2-v7-static-evidence.md:1479-1487`

```text
  1479      47:     claimed_child_parents: tuple[str, ...]
  1480      48:     prior_heads: tuple[str, ...]
  1481  ```
  1482  
  1483  #### `docs/fubix-v6-transition-semantic-mismatch-model.py:52`
  1484  
  1485  ```text
  1486      49:     next_heads: tuple[str, ...]
  1487      50: 
```

### `docs/asd2-v7-static-evidence.md:1493-1501`

```text
  1493      56:         and not permit.consumed
  1494      57:         and permit.locator == cert.child_locator
  1495  ```
  1496  
  1497  #### `docs/fubix-v6-transition-semantic-mismatch-model.py:65`
  1498  
  1499  ```text
  1500      62:     )
  1501      63: 
```

### `docs/asd2-v7-static-evidence.md:1507-1515`

```text
  1507      69:         and child.ciphertext_commitment == cert.child_ciphertext
  1508      70:         and child.actual_logical_digest == cert.claimed_child_digest
  1509  ```
  1510  
  1511  #### `docs/fubix-v6-transition-semantic-mismatch-model.py:77`
  1512  
  1513  ```text
  1514      74: 
  1515      75: def corrected_server_accepts(
```

### `docs/asd2-v7-static-evidence.md:1521-1529`

```text
  1521      81: 
  1522      82:     The commitment covers the exact logical identity and parent set; the encrypted body
  1523  ```
  1524  
  1525  #### `docs/fubix-v6-transition-semantic-mismatch-model.py:114`
  1526  
  1527  ```text
  1528     111:     )
  1529     112: 
```

### `docs/asd2-v7-static-evidence.md:1875-1883`

```text
  1875    2569:             && child_semantics_match_transition(&permit, certificate);
  1876    2570:         if !valid {
  1877  ```
  1878  
  1879  #### `formal/fubix-v5-executable-model.py:91`
  1880  
  1881  ```text
  1882      88:     epoch: int
  1883      89:     parents: tuple[str, ...]
```

### `docs/asd2-v7-static-evidence.md:1889-1897`

```text
  1889      95: @dataclass(frozen=True)
  1890      96: class Cutover:
  1891  ```
  1892  
  1893  #### `formal/fubix-v5-executable-model.py:102`
  1894  
  1895  ```text
  1896      99:     previous_heads: tuple[str, ...]
  1897     100:     visibility_floor: str | None
```

### `docs/asd2-v7-static-evidence.md:1903-1911`

```text
  1903     106: 
  1904     107: @dataclass(frozen=True)
  1905  ```
  1906  
  1907  #### `formal/fubix-v5-executable-model.py:118`
  1908  
  1909  ```text
  1910     115:     grant: str
  1911     116:     persona: str
```

### `docs/asd2-v7-static-evidence.md:1917-1925`

```text
  1917     122: def load_scoped(
  1918     123:     tips: tuple[str, ...], revisions: dict[str, Revision], cutover: Cutover
  1919  ```
  1920  
  1921  #### `formal/fubix-v5-executable-model.py:138`
  1922  
  1923  ```text
  1924     135:         if name == cutover.floor:
  1925     136:             assert revision.snapshot
```

### `docs/asd2-v7-static-evidence.md:1931-1939`

```text
  1931     142:         assert revision.parents
  1932     143:         queue.extend(revision.parents)
  1933  ```
  1934  
  1935  #### `formal/fubix-v5-executable-model.py:168`
  1936  
  1937  ```text
  1938     165:         and event.persona == persona
  1939     166:         and event.grant_commitment == commitment
```

### `docs/asd2-v7-static-evidence.md:1945-1953`

```text
  1945     172: def main() -> None:
  1946     173:     base = Command(
  1947  ```
  1948  
  1949  #### `formal/fubix-v5-executable-model.py:237`
  1950  
  1951  ```text
  1952     234:     assert visibility_authorized(v0, grant) and visibility_authorized(v1, grant)
  1953     235:     for field, value in {
```

### `docs/asd2-v7-static-evidence.md:1959-1967`

```text
  1959     241:     scoped_visibility = set(cutover.visibility_snapshot)
  1960     242:     if v1.hidden:
  1961  ```
  1962  
  1963  #### `formal/fubix-v6-executable-model.py:39`
  1964  
  1965  ```text
  1966      36:     next_heads: tuple[str, ...]
  1967      37:     prior_visibility: str | None
```

### `docs/asd2-v7-static-evidence.md:1973-1981`

```text
  1973      43: @dataclass
  1974      44: class Head:
  1975  ```
  1976  
  1977  #### `formal/fubix-v6-executable-model.py:64`
  1978  
  1979  ```text
  1980      61:     child = permit.child
  1981      62:     common = (
```

### `docs/asd2-v7-static-evidence.md:1987-1995`

```text
  1987      68:         and permit.manifest == certificate.predecessor_manifest
  1988      69:         and permit.generation == certificate.predecessor_generation
  1989  ```
  1990  
  1991  #### `formal/fubix-v6-executable-model.py:135`
  1992  
  1993  ```text
  1994     132:     attacks = {
  1995     133:         "random selected digest": replace(valid, next_heads=("random",)),
```

### `docs/asd3-v4-static-evidence.md:14-33`

```text
    14  - `python3 -m py_compile scripts/*.py docs/*.py`: passed.
    15  - `bash -n scripts/*.sh`: passed.
    16  - Checked-in WASM magic/version: valid.
    17  - Rust test attributes found statically: 429; the repository claim of 432 executed tests remains unverified here.
    18  - `python3 docs/fubix-v4-state-model.py`: reproduced the committed output exactly.
    19  ```text
    20  aggregate splice candidates rejected: 62
    21  child authorization states checked: 48 (2 accepted)
    22  shorten/create serializations checked: 2
    23  INVARIANTS HOLD: no Frankenstate, read-write escalation, Persona substitution, or post-expiry child fetch
    24  ```
    25  ## Source-grounded executable models generated by this review
    26  - `fubix-v4-nonce-confusion-model.py` SHA-256 `09952f82c47cc527f87ea346de6379b719ea40c97a2f918cca5421ce19054bf4`
    27  - `fubix-v4-epoch-visibility-model.py` SHA-256 `638bfba17c6e4f2873339b4ef26da2adb9566563b2b84040cd4960b2180da549`
    28  
    29  These are minimal abstract models of the concrete control flow and loader invariants. They are not compiled-binary exploits and do not substitute for executing the Rust integration tests.
    30  
    31  ## Selected source evidence
    32  ### NonceRecord stores only outcome and expiry
    33  
```

### `docs/asd3-v4-static-evidence.md:1045-1053`

```text
  1045      37 | purge authority, but it does not provide within-Drop unlinkability. It also sees current selected revision
  1046      38 | digests and their count, plus the parent/depth shape of the authority graph; it
  1047      39 | does not receive the keys that map revision digests to storage locators.
  1048  ```
  1049  ### Finite TLA+ model scope
  1050  
  1051  `formal/FubixV4.tla:1-90`
  1052  
  1053  ```text
```

### `docs/asd3-v4-static-evidence.md:1141-1154`

```text
  1141      88 | Safety == TypeOK /\ ChildBound /\ NoReplay
  1142      89 | 
  1143      90 | =============================================================================
  1144  ```
  1145  ### ProVerif model scope
  1146  
  1147  `formal/fubix-v4-auth.pv:1-51`
  1148  
  1149  ```text
  1150       1 | (* Symbolic correspondence model for v4 child authorization and audit Persona binding. *)
  1151       2 | 
  1152       3 | type key.
  1153       4 | type pubkey.
  1154       5 | type bitstring.
```

### `docs/colleague-review-integrated-architecture-v2.md:33-49`

```text
    33  - concurrent edits are last-writer-wins and silently lose branches;
    34  - revision signatures are never verified and are not structurally verifiable by readers;
    35  - hiding rewrites and erases a revision rather than appending a visibility event;
    36  - delegation encrypts a JSON object but does not authenticate the purported grantor or obtain a delegate countersignature;
    37  - the authority model does not meaningfully distinguish `edit` from `own`;
    38  - its global Mark creates an identity-linkage surface contrary to the required per-Drop identity model;
    39  - root-derived private keys are kept extractable in application state;
    40  - fragment capabilities are retained in browser state and are not scrubbed from the URL;
    41  - raw mutation bearer capabilities and opaque locators are exposed to conventional server logging surfaces.
    42  
    43  **Disposition:**
    44  
    45  - Treat `report.md` as a valuable threat-model and product-requirement input, subject to the corrections in §5.
    46  - Treat Umbra’s documents as a source of selected terminology and UX concepts.
    47  - Treat Umbra’s protocol and implementation as a throwaway exploratory prototype, not as a branch to harden incrementally.
    48  - Preserve the prior capability-addressed architecture, while integrating the additions and corrections specified in §§7–18 below.
    49  
```

### `docs/colleague-review-integrated-architecture-v2.md:212-220`

```text
   212  The integrated architecture now defines client-integrity profiles explicitly:
   213  
   214  1. **Ordinary browser client:** trusts the application origin for each loaded release.
   215  2. **Installed signed web bundle / Isolated Web App:** improved code integrity where supported, but platform-specific.
   216  3. **Signed reproducible native client:** required for the strongest active-origin threat model.
   217  
   218  #### 5.1.4 No-log policy versus source anonymity
   219  
   220  `report.md:118–124` correctly separates operator logging policy from architectural source-address separation. The consolidated design retains:
```

### `docs/colleague-review-integrated-architecture-v2.md:298-306`

```text
   298  #### 5.2.6 “Adopt age/UCAN/Macaroons wholesale” is not justified
   299  
   300  `report.md:188–190` overstates the fit of these systems.
   301  
   302  - **age** is a file-encryption format and recipient-stanza model, not a complete countersigned, revocable, rights-scoped grant protocol.
   303  - **UCAN** typically uses signed capability chains and decentralized identifiers, which can create persistent linkage and transferable evidence.
   304  - **Macaroons** are bearer credentials with caveats; they do not by themselves provide recipient-confidential Grant delivery, countersigned acceptance, or per-recipient revocation.
   305  
   306  The correct integration is conceptual: attenuated capabilities, explicit caveats, and recipient-wrapped key material. The actual Grant must be a purpose-built, versioned, deterministic object using standardized HPKE and signatures only where their evidence properties are desired.
```

## Checked-in WebAssembly

- `web/fubix_web.wasm`: `7d5f3092a058881c9a885f5073d6dd8bd366093f88f83efeacb3805affacb7b1`, 1535029 bytes, header `0061736d01000000`
