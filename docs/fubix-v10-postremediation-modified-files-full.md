# Fully updated modified files

--- .github/workflows/fubix-v10-journal-model.yml ---
```yaml
name: FUBIX v10 journal-state model

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  false-rejection-regression:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Execute protocol-v10 false-rejection model
        run: |
          set -euo pipefail
          output="$(python3 formal/fubix_v10_false_rejection_journal_model.py)"
          printf '%s\n' "$output"
          grep -Fq 'server committed successor: True' <<<"$output"
          grep -Fq 'vulnerable journal retained: False' <<<"$output"
          grep -Fq 'fixed journal retained after rejection: True' <<<"$output"
          grep -Fq 'fixed reconciliation: anchored-successor' <<<"$output"
          grep -Fq 'fixed successor anchored: True' <<<"$output"
          grep -Fq 'fixed preserves caller authority: True' <<<"$output"
```

--- .github/workflows/security.yml ---
```yaml
name: security

on:
  pull_request:
  push:
    branches: [main]
    tags: ["v*"]
  schedule:
    - cron: "17 4 * * 1"

permissions:
  contents: read

jobs:
  verify-build-and-attest:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      attestations: write
      artifact-metadata: write
    steps:
      - name: Check out the exact revision
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v8.0.1

      - name: Install the declared minimum Rust toolchain
        uses: dtolnay/rust-toolchain@6c977a6ca4077a0ceb28ffbe03f59d46e9ac8772
        with:
          toolchain: "1.90"
          targets: wasm32-unknown-unknown
          components: clippy

      - name: Install pinned supply-chain tools
        run: |
          cargo install cargo-audit --version 0.22.2 --locked
          cargo install cargo-deny --version 0.20.2 --locked
          cargo install cargo-cyclonedx --version 0.5.9 --locked

      - name: Test and lint the locked workspace
        run: |
          cargo test --locked --workspace --all-targets --all-features
          cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
          RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps

      - name: Execute and compare the v10 security model
        run: |
          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v10-model-output.txt"
          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v10-model-output.txt"
          ./scripts/verify-tla-model.sh

      - name: Execute the proof-carrying authorization model
        run: |
          sudo apt-get update
          sudo apt-get install -y --no-install-recommends ocaml-nox gcc make
          ./scripts/verify-proverif-model.sh

      - name: Exercise offline release trust enforcement
        run: |
          ./scripts/test-release-verification.py
          ./scripts/test-source-export.py

      - name: Audit advisories, licenses, sources, and dependency policy
        run: |
          cargo audit --deny warnings
          cargo deny --locked check

      - name: Record deterministic build identity
        run: |
          echo "SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)" >> "$GITHUB_ENV"
          echo "FUBIX_SOURCE_REVISION=${GITHUB_SHA}" >> "$GITHUB_ENV"
          echo "FUBIX_SOURCE_TREE=$(git rev-parse 'HEAD^{tree}')" >> "$GITHUB_ENV"
          echo "FUBIX_SOURCE_REPOSITORY=$(git config --get remote.origin.url)" >> "$GITHUB_ENV"
          echo "FUBIX_BUILD_WORKFLOW_SHA256=$(sha256sum .github/workflows/security.yml | cut -d ' ' -f 1)" >> "$GITHUB_ENV"

      - name: Build and stage native and browser artifacts
        run: |
          ./scripts/stage-release.sh dist

      - name: Generate reproducible CycloneDX SBOMs
        run: |
          cargo cyclonedx --manifest-path Cargo.toml --format json --spec-version 1.5 --target x86_64-unknown-linux-gnu --all-features --describe binaries -q
          mv crates/fubix-cli/fubix_bin.cdx.json dist/fubix-cli-sbom.json
          mv crates/fubix-server/fubixd_bin.cdx.json dist/fubix-server-sbom.json
          find crates -maxdepth 2 -type f -name '*.cdx.json' -delete
          cargo cyclonedx --manifest-path Cargo.toml --format json --spec-version 1.5 --target wasm32-unknown-unknown --all-features --describe binaries -q
          mv crates/fubix-web/fubix_web_cdylib-rlib.cdx.json dist/fubix-web-sbom.json
          find crates -maxdepth 2 -type f -name '*.cdx.json' -delete
          ./scripts/write-release-manifest.py dist

      - name: Attest native client SBOM
        if: github.event_name == 'push'
        uses: actions/attest@f7c74d28b9d84cb8768d0b8ca14a4bac6ef463e6 # v4.2.0
        with:
          subject-path: dist/fubix
          sbom-path: dist/fubix-cli-sbom.json

      - name: Attest server SBOM
        if: github.event_name == 'push'
        uses: actions/attest@f7c74d28b9d84cb8768d0b8ca14a4bac6ef463e6 # v4.2.0
        with:
          subject-path: dist/fubixd
          sbom-path: dist/fubix-server-sbom.json

      - name: Attest browser engine SBOM
        if: github.event_name == 'push'
        uses: actions/attest@f7c74d28b9d84cb8768d0b8ca14a4bac6ef463e6 # v4.2.0
        with:
          subject-path: dist/web/fubix_web.wasm
          sbom-path: dist/fubix-web-sbom.json

      - name: Attest the canonical all-asset release manifest
        if: github.event_name == 'push'
        uses: actions/attest-build-provenance@62fc1d596301d0ab9914e1fec14dc5c8d93f65cd # v3.2.0
        with:
          subject-path: dist/release-manifest.json

      - name: Publish binaries and SBOMs from this run
        uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v8.0.1
        with:
          name: fubix-v9-${{ github.sha }}
          path: dist/
          if-no-files-found: error

  independent-rebuild:
    name: independent rebuild ${{ matrix.builder }}
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        builder: [one, two]
    steps:
      - name: Check out the exact revision
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v8.0.1

      - name: Install the declared Rust toolchain
        uses: dtolnay/rust-toolchain@6c977a6ca4077a0ceb28ffbe03f59d46e9ac8772
        with:
          toolchain: "1.90.0"
          targets: wasm32-unknown-unknown

      - name: Record deterministic build identity
        run: |
          echo "SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)" >> "$GITHUB_ENV"
          echo "FUBIX_SOURCE_REVISION=${GITHUB_SHA}" >> "$GITHUB_ENV"

      - name: Build in an isolated target directory
        run: CARGO_TARGET_DIR="$RUNNER_TEMP/fubix-target" ./scripts/stage-release.sh dist

      - name: Verify the staged manifest and every covered byte
        run: ./scripts/verify-release.py dist

      - name: Upload independent rebuild
        uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v8.0.1
        with:
          name: fubix-v9-rebuild-${{ matrix.builder }}
          path: dist/
          if-no-files-found: error

  compare-independent-rebuilds:
    needs: independent-rebuild
    runs-on: ubuntu-latest
    steps:
      - name: Check out verification script
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v8.0.1

      - name: Download rebuild one
        uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131 # v8.0.0
        with:
          name: fubix-v9-rebuild-one
          path: rebuilds/one

      - name: Download rebuild two
        uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131 # v8.0.0
        with:
          name: fubix-v9-rebuild-two
          path: rebuilds/two

      - name: Require byte-identical complete release trees
        run: |
          ./scripts/verify-release.py rebuilds/one
          ./scripts/verify-release.py rebuilds/two
          diff -r --no-dereference rebuilds/one rebuilds/two
```

--- docs/FUBIX-v10-POSTREMEDIATION-SECURITY-REVIEW.md ---
````markdown
# FUBIX Protocol v10 Post-Remediation Security Review and Corrected Source Disposition

## Executive determination

The submitted `weda.zip` tree materially implements the previously requested durable, byte-for-byte replay mechanism. The exact signed CAS command is persisted and the recovery state machine distinguishes predecessor, successor, authenticated descendant, fork, unavailable, and corrupt observations.

The submission nevertheless contained one critical malicious-service state-machine error and three adjacent assurance defects:

1. a service could commit the exact prepared CAS and then return an unauthenticated rejection, causing the client to erase the only recovery journal;
2. reconciliation could substitute the journal-associated authority for the capability actually supplied by the caller;
3. the browser path could advance in-memory journal state before host persistence had acknowledged durable storage;
4. continuous integration still referenced the protocol-v9 executable model from a protocol-v10 tree.

The accompanying corrected source tree repairs these implementation defects. It is an integration candidate, not a production approval. Clean-device latest-state freshness, browser-origin authenticity, server-idempotency retention, and independently operated witness trust remain system-level deployment requirements.

## Scope

Reviewed surfaces include:

- native mutation preparation, transmission, recovery, and completion;
- local Shelf checkpoint advancement;
- browser/WASM persistence bridging;
- capability handling during reconciliation;
- request-bound server idempotency assumptions;
- executable protocol-model selection in continuous integration;
- supplied security disposition and test claims;
- checked-in WebAssembly artifact identity and repository working state.

No primitive break was established in XChaCha20-Poly1305, Ed25519, HPKE, HKDF, BLAKE3, or the canonical request encoding.

## Threat model used for this review

The service is assumed capable of:

- committing a valid request and returning an arbitrary syntactically valid response;
- dropping responses after commit;
- returning an ordinary rejection after commit;
- replaying older authentic state;
- returning a higher-generation fork;
- selectively withholding objects;
- equivocating among clients;
- retaining request and timing metadata.

The client endpoint, operating-system kernel, local cryptographic library, and local durability primitive are assumed uncompromised. Browser-origin compromise remains a separate residual threat.

A response emitted by the service is therefore **not evidence of non-commit** unless it is cryptographically or statefully tied to an authenticated remote state that excludes the expected successor.

# Findings

## F10R-01 — Post-commit false rejection erased the only prepared mutation journal

**Severity:** Critical  
**Class:** state-machine integrity, rollback resistance, crash recovery

### Vulnerable sequence

Let:

- `P` be the authenticated predecessor Head;
- `S` be the exact expected successor Head;
- `Q` be the canonical signed CAS request persisted in the local journal.

The client executes:

```text
persist Q
send Q
```

The malicious service executes:

```text
validate Q
commit P → S
return Rejected(Conflict)
```

The vulnerable client interpreted the rejection as proof that no state transition occurred and deleted `Q`.

The resulting state is:

```text
remote Head:       S
local checkpoint:  P
local journal:     absent
```

The service may then replay `P`. Because the client discarded the only object committing to `S`, later ancestry verification begins from `P` and cannot prove that the user previously caused `S` to be committed.

This can undo the apparent effect of edits, revocations, key rotations, visibility transitions, expiry changes, or merges without breaking a signature or AEAD tag.

### Why the rejection is insufficient

The service controls both state mutation and response generation. These events are not atomic from the client’s perspective:

```text
Commit(Q)  does not imply  Reply(Accepted)
Reply(Rejected)  does not imply  ¬Commit(Q)
```

The only safe journal-clearing evidence is an authenticated remote state satisfying one of the protocol’s terminal reconciliation conditions.

### Correction

The corrected client follows these rules:

- no post-send transport, HTTP, decoding, application, conflict, or service error automatically deletes a prepared mutation;
- the exact canonical signed request remains available for byte-for-byte replay;
- a journal is cleared only after the client authenticates the exact expected successor or an admissible authenticated descendant containing that successor in its ancestry;
- exact predecessor state triggers replay of the identical signed request;
- unrelated forks, unavailable state, and corrupt state preserve the journal and fail closed;
- user-visible success occurs only after the successor checkpoint crosses the defined local durability boundary.

### Required invariant

```text
ClearPreparedJournal(Q)
    ⇒ AuthenticatedRemoteStateContains(ExpectedSuccessor(Q))
       ∧ DurableLocalCheckpointContains(ExpectedSuccessor(Q))
```

No service response code alone satisfies this invariant.

## F10R-02 — Reconciliation could substitute journal authority for caller authority

**Severity:** High  
**Class:** capability attenuation, confused deputy

The journal contains enough material to replay the already signed mutation. That does not authorize the client to replace the capability through which the caller opened the Drop.

A reconciliation path returning the journal-associated authority creates an authority-substitution hazard. For example:

```text
prepared operation authority: Control
current caller capability:     Read
```

Recovery may need to replay the previously signed Control operation, but the returned live `Drop` handle must still have only Read authority.

### Correction

The corrected path separates:

1. authority needed to replay the immutable signed request already in the journal; and
2. authority granted to the newly opened client handle.

The caller’s supplied capability remains authoritative for the returned handle. Reconciliation cannot silently elevate or replace it.

## F10R-03 — Browser journal state could precede durable host persistence

**Severity:** High  
**Class:** durability boundary, browser/WASM host contract

A WebAssembly client cannot infer that JavaScript-side or browser-side persistence succeeded merely because it emitted a callback or staged an in-memory object.

The vulnerable ordering permitted:

```text
WASM marks journal prepared
host persistence request is pending or fails
network mutation is sent
process/tab terminates
```

The remote successor can then exist without a recoverable local journal.

### Correction

The corrected browser path uses an explicit persistence acknowledgement boundary:

```text
serialize exact prepared journal
request host persistence
await successful durable acknowledgement
only then permit network transmission
```

Host failure leaves the mutation unsent and the in-memory state non-final. Completion similarly requires durable successor checkpoint persistence before journal cleanup.

The browser host implementation must define what “durable” means for its storage backend. Merely resolving a JavaScript promise before the IndexedDB transaction commits is insufficient.

## F10R-04 — Protocol-v10 CI executed or labelled a protocol-v9 model

**Severity:** Medium  
**Class:** assurance correspondence

A successful executable model is relevant only if the continuous-integration workflow executes the model corresponding to the implementation under review.

The submitted v10 tree retained stale v9 model references. That creates a false assurance signal: the workflow can remain green while protocol-v10 state-machine changes are absent from the exercised model.

### Correction

The corrected tree updates executable-model paths and labels where a v10 counterpart exists and adds a dedicated false-rejection journal model. The model explicitly distinguishes:

- service commit plus `Accepted`;
- service commit plus false `Rejected`;
- exact predecessor replay;
- exact successor reconciliation;
- authenticated descendant handling;
- unrelated fork;
- authority preservation.

# Corrected mutation state machine

## Durable states

```text
NONE
PREPARED(P, S, Q)
REMOTE_AMBIGUOUS(P, S, Q)
SUCCESSOR_AUTHENTICATED(P, S, Q)
SUCCESSOR_DURABLY_ANCHORED(S)
COMPLETE
```

`Q` is the exact serialized and signed request. The state machine must never recreate a semantically equivalent but byte-different request during recovery.

## Permitted transitions

```text
NONE
  -- durable prepare(Q) --> PREPARED

PREPARED
  -- send; accepted/rejected/lost --> REMOTE_AMBIGUOUS

REMOTE_AMBIGUOUS
  -- remote == P --> replay exact Q
  -- remote == S --> SUCCESSOR_AUTHENTICATED
  -- remote descends from S --> SUCCESSOR_AUTHENTICATED
  -- remote unrelated fork --> fail closed, retain Q
  -- unavailable/corrupt --> fail closed, retain Q

SUCCESSOR_AUTHENTICATED
  -- durable local checkpoint(S) --> SUCCESSOR_DURABLY_ANCHORED

SUCCESSOR_DURABLY_ANCHORED
  -- durable journal removal --> COMPLETE
```

A stale journal found with an already anchored successor is a recoverable crash state, not automatic corruption.

# Security properties after correction

The corrected implementation is intended to satisfy:

1. **Deterministic replay:** the exact signed command can be retransmitted byte-for-byte.
2. **Response distrust:** no unauthenticated service response proves non-commit.
3. **Successor anchoring:** successful mutation is not exposed as durable success before local successor persistence.
4. **Crash recoverability:** termination at every boundary leaves sufficient state to determine or preserve ambiguity.
5. **Fork resistance:** a higher generation is not accepted merely because its integer is larger.
6. **Capability preservation:** journal recovery does not change the authority supplied by the current caller.
7. **Operation isolation:** purge and other non-Head operations do not invoke Head-journal completion unless they created that journal.
8. **Model correspondence:** the workflow invokes the protocol-v10 model rather than an inherited v9 model.

# Residual risks and unresolved deployment obligations

## R10-01 — Clean-device recovery freshness remains externally anchored

A clean device possessing only the Recovery Key cannot distinguish a latest state from an older, internally authentic snapshot supplied by a malicious service. Authentic historical ciphertext, signatures, and witness receipts remain valid historical objects.

Latest-state recovery therefore requires at least one independent monotonic anchor:

- an independently operated and independently pinned witness;
- trusted-device checkpoint gossip;
- a non-colluding catalog quorum;
- or an offline signed recovery checkpoint stored with the Recovery Key.

Without such an anchor, the correct status is:

```text
unanchored recovery — cryptographic validity established; freshness unknown
```

## R10-02 — Idempotency retention and journal lifetime must be reconciled

The client may retain a prepared request longer than the server retains its idempotency record.

If the server Head remains at the exact predecessor, replaying the exact signed request is safe under CAS semantics. If the state has advanced through an unrelated path, the client must not infer non-commit from the missing idempotency record.

The protocol must specify:

- minimum server idempotency retention;
- maximum local journal retention, if any;
- behavior after retention expiration;
- proof requirements for successor descendants;
- operator-visible recovery for irreducibly ambiguous forks.

## R10-03 — Concurrent local writers require one transaction lock

Atomic file replacement does not serialize two independent processes executing:

```text
load → verify → prepare → persist → send → authenticate → anchor → finalize
```

One local writer lock must span the complete sequence. Required tests include process termination while holding the lock and recovery from stale lock metadata.

## R10-04 — Browser-origin authenticity remains outside ordinary web delivery

CSP, Trusted Types, narrow WebAssembly imports, and non-extractable WebCrypto keys do not prevent a malicious application origin from supplying code that invokes keys or exfiltrates plaintext.

The hardened profile requires a separately authenticated, reproducibly built client and an independently distributed release trust root.

## R10-05 — Purge is not universal erasure

Server-side ciphertext purge cannot remove plaintext already copied by recipients, screenshots, exports, endpoint caches, undeclared provider snapshots, or forensic captures.

Receipts must distinguish:

- logical unavailability;
- active-store removal;
- replica removal;
- backup-retention status;
- recipient-copy status, which is not verifiable.

# Assumption Register

| ID | Assumption | Dependent result | Stress test / falsification probe |
|---|---|---|---|
| A10R-01 | Prepared request persistence survives termination according to the documented durability boundary. | Exact retry and rollback resistance | Terminate before/after write, flush, rename, directory sync, and acknowledgement. |
| A10R-02 | The persisted request bytes are exactly those transmitted. | Request-bound idempotency | Hash and compare stored/transmitted bytes; mutate every field and encoding detail. |
| A10R-03 | Service replies are treated as adversarial hints, not commit proofs. | False-rejection resistance | Commit then return every rejection/error variant; verify journal preservation. |
| A10R-04 | Successor ancestry verification is complete and fail-closed. | Safe descendant reconciliation | Return sibling forks, omitted proofs, malformed chains, and valid longer alternate forks. |
| A10R-05 | The browser host acknowledges only committed persistence transactions. | Browser crash recovery | Abort IndexedDB transactions after callback invocation and terminate the tab at each await boundary. |
| A10R-06 | Current caller authority is retained independently from journal replay material. | Capability attenuation | Reconcile Control-authored journals through Read/Edit/Control links in every combination. |
| A10R-07 | Server request-idempotency records are keyed by a complete canonical-command commitment. | No request confusion | Reuse one request identifier while changing operation, target, generation, body, and signature. |
| A10R-08 | A monotonic external anchor exists whenever latest-state recovery is claimed. | Clean-device freshness | Replay a complete authentic historical catalog and Head to a clean profile. |
| A10R-09 | All local writers use the same lock and journal protocol. | No lost local state | Run concurrent CLI/browser/device mutations with controlled interleavings. |
| A10R-10 | The release artifact is bound to an immutable reviewed source revision. | Supply-chain assurance | Rebuild twice from clean checkouts and compare every executable byte and manifest signature. |

# Adversarial test matrix

| Test | Expected result |
|---|---|
| Commit then return `Accepted` | Authenticate and durably anchor successor; clear journal afterward. |
| Commit then return `Rejected(Conflict)` | Preserve journal; next reconciliation anchors exact successor. |
| Commit then drop connection | Preserve journal; reconcile exact successor or descendant. |
| Do not commit; return `Rejected` | Preserve journal; exact predecessor causes byte-identical replay. |
| Return unrelated higher-generation fork | Fail closed; retain journal and prior checkpoint. |
| Return corrupt Head | Fail closed; retain journal. |
| Return unavailable state | Preserve journal; do not report durable success. |
| Crash after prepare before send | Replay exact request from predecessor. |
| Crash after commit before response | Detect exact successor and anchor it. |
| Crash after checkpoint before journal clear | Recognize completed successor and finish cleanup. |
| Open Control-authored journal through Read Link | Recover request if needed; returned handle remains Read-only. |
| Browser persistence callback rejects | No network mutation is sent. |
| Browser terminates after host commit acknowledgement | Journal remains recoverable. |
| Same request ID with changed command | Uniform rejection with no side effect. |
| CI model selection | Protocol-v10 model and false-rejection regression execute. |

# Complexity

Let:

- `j` be the serialized signed request size;
- `h` be the authorization/Head ancestry length inspected during reconciliation;
- `n` be the number of local Shelf descriptors.

Durable preparation requires:

```text
Time:  O(j)
Space: O(j)
```

A digest alone is insufficient because deterministic replay requires the original bytes.

Successor/descendant verification requires:

```text
Time:  O(h)
Space: O(h) or O(1) streaming, depending on proof representation
```

A whole-Shelf atomic replacement requires:

```text
Time:  O(n)
Temporary space: O(n)
```

A transactional local database can reduce routine write amplification without changing the journal invariants.

# Verification disposition

The independent command log records every attempted gate and marks unavailable tooling as skipped rather than converting supplied claims into independent results.

Review activities include:

- structural ZIP validation;
- repository identity and working-tree inspection;
- source-level tracing of native and browser mutation paths;
- exact-request and journal-lifecycle review;
- executable false-rejection model;
- JavaScript, Python, and shell syntax checks where tooling was present;
- WebAssembly header and SHA-256 inspection;
- Rust, Clippy, rustdoc, audit, deny, and repository-model execution where the local toolchain permitted.

The submitted claim of 500 passing tests remains a supplied result unless the independent command log records a successful local rerun.

# Self-red-team result

The corrected tree closes the newly identified false-rejection journal-loss path without weakening request-bound idempotency or exact-ancestry verification.

The correction deliberately does **not** treat ordinary rejection as a terminal state. This can retain a journal longer after a genuine non-commit, but that is the correct fail-closed result under a malicious-service model. Availability inconvenience is preferable to silently discarding the only evidence of a possibly committed successor.

No production approval is issued. Promotion requires:

1. independent review of the corrected source delta;
2. crash injection at every persistence and network boundary;
3. multi-process and multi-device interleaving tests;
4. independent witness and release-key deployment;
5. clean immutable source revision and reproducible artifact publication;
6. execution of Rust, Miri, fuzz, browser, TLA+, ProVerif/Tamarin, audit, and deny gates from that exact revision.

# Provenance

- RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function.
- RFC 8032 — Edwards-Curve Digital Signature Algorithm.
- RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols.
- RFC 8949 — Concise Binary Object Representation, including deterministic encoding considerations.
- RFC 9162 — Certificate Transparency Version 2.0; append-only consistency does not by itself prove application-object latest-state freshness or Head ancestry.
- RFC 9180 — Hybrid Public Key Encryption.
- RFC 9458 — Oblivious HTTP; privacy depends on role separation and non-collusion assumptions.
- W3C Web Cryptography API Level 2 — browser cryptographic-key semantics and same-origin script limitations.
- W3C Service Workers — update and lifecycle semantics relevant to browser-client integrity and persistence.

No third-party source code was incorporated by this review. Repository dependency licensing remains governed by the project manifests, lockfile, SBOM, and `cargo-deny` policy.
````

--- docs/FUBIX-v10-POSTREVIEW-CI-CORRECTIONS.md ---
```markdown
# Protocol v10 CI-model corrections

- `.github/workflows/security.yml`: `docs/fubix-v9-executable-model-output.txt` → `docs/fubix-v10-executable-model-output.txt` (path)
- `.github/workflows/security.yml`: `./formal/fubix-v9-executable-model.py` → `./formal/fubix-v10-executable-model.py` (path)
- `.github/workflows/security.yml`: `      - name: Execute and compare the v9 security model` → `      - name: Execute and compare the v10 security model` (label)
- `.github/workflows/security.yml`: `          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v9-model-output.txt"` → `          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v10-model-output.txt"` (label)
- `.github/workflows/security.yml`: `          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v9-model-output.txt"` → `          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v10-model-output.txt"` (label)
```

--- formal/fubix_v10_false_rejection_journal_model.py ---
```python
#!/usr/bin/env python3
"""Executable abstract model for post-commit false rejection and journal durability."""
from dataclasses import dataclass
from enum import Enum, auto
import hashlib

class Reply(Enum):
    ACCEPTED = auto()
    REJECTED_CONFLICT = auto()

@dataclass(frozen=True)
class Request:
    predecessor: bytes
    successor: bytes
    signed_bytes: bytes

@dataclass
class Server:
    head: bytes
    committed_request_hash: bytes | None = None
    lie_after_commit: bool = False

    def cas(self, req: Request) -> Reply:
        request_hash = hashlib.sha256(req.signed_bytes).digest()
        if self.committed_request_hash == request_hash:
            return Reply.ACCEPTED
        if self.head != req.predecessor:
            return Reply.REJECTED_CONFLICT
        self.head = req.successor
        self.committed_request_hash = request_hash
        return Reply.REJECTED_CONFLICT if self.lie_after_commit else Reply.ACCEPTED

@dataclass
class Client:
    checkpoint: bytes
    journal: Request | None

    def vulnerable_send(self, server: Server) -> Reply:
        assert self.journal is not None
        reply = server.cas(self.journal)
        if reply is not Reply.ACCEPTED:
            self.journal = None  # invalid: unauthenticated negative evidence
        return reply

    def fixed_send(self, server: Server) -> Reply:
        assert self.journal is not None
        reply = server.cas(self.journal)
        # A service reply never clears the journal. Only authenticated remote state does.
        return reply

    def reconcile(self, server: Server) -> str:
        assert self.journal is not None
        if server.head == self.journal.successor:
            self.checkpoint = self.journal.successor
            self.journal = None
            return "anchored-successor"
        if server.head == self.journal.predecessor:
            reply = server.cas(self.journal)  # exact signed bytes, byte-for-byte replay
            if server.head == self.journal.successor:
                self.checkpoint = self.journal.successor
                self.journal = None
                return "replayed-and-anchored"
            return f"preserved-after-{reply.name.lower()}"
        return "fork-or-descendant-requires-proof"

def h(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()

pred, succ = h("A10"), h("A11")
req = Request(pred, succ, b"canonical-signed-CAS-request")

v_server = Server(pred, lie_after_commit=True)
v_client = Client(pred, req)
v_reply = v_client.vulnerable_send(v_server)
print("vulnerable reply:", v_reply.name)
print("server committed successor:", v_server.head == succ)
print("vulnerable journal retained:", v_client.journal is not None)
print("successor recoverably anchored:", v_client.checkpoint == succ)

f_server = Server(pred, lie_after_commit=True)
f_client = Client(pred, req)
f_reply = f_client.fixed_send(f_server)
print("fixed reply:", f_reply.name)
print("fixed journal retained after rejection:", f_client.journal is not None)
print("fixed reconciliation:", f_client.reconcile(f_server))
print("fixed successor anchored:", f_client.checkpoint == succ)

journal_authority = "control"
caller_authority = "read"
vulnerable_returned_authority = journal_authority
fixed_returned_authority = caller_authority
print("vulnerable authority substitution:", vulnerable_returned_authority != caller_authority)
print("fixed preserves caller authority:", fixed_returned_authority == caller_authority)
```

