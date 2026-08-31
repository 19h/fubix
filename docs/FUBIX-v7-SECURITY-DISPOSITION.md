# Fubix protocol v7 disposition of the v6 security review

Date: 2026-08-31

This document maps every finding in
[`fubix-v6-security-review.md`](fubix-v6-security-review.md) to the current v7
implementation. “Resolved” means the cited defect is closed in this workspace;
it does not mean the system has received independent validation or is ready for
public deployment.

## Verdict

The critical semantic split and the high-severity Grant, resource, and active
deletion defects have code-level v7 corrections and dynamic regressions. The
repository remains **not approved for public or sensitive deployment**. A
signed exact deletion receipt, independent model execution/audit, independent
release builders and trust roots, witness operation, global capacity controls,
and reviewed deployment/retention policy remain open.

## Finding matrix

| Finding | v7 disposition | Evidence |
|---|---|---|
| F6-01 — encrypted/public transition semantics can disagree | **Resolved in v7.** There is one authoritative public `ChildSemantic` envelope; private history wire forms omit independent topology. Transitions bind its digest and the full sealed object, while non-Repair parents/predecessors must equal the Head state observed at permit issue. Restricted `open_for_repair` plus `HeadRepair` provides a controller-only quarantined floor. | semantic mismatch, impossible-parent, exact relation, and damaged-history repair/reopen tests |
| F6-02 — Grant acceptance does not prove Invitation/API consent | **Resolved in v7.** Complete signed Invitation evidence is embedded. Acceptance binds the exact offer/Invitation/fresh scoped key/time and requires separately domain-separated Invitation-key and scoped-key proofs; Audit adds Persona evidence. Future issue/accept times are rejected and installation requires a live, bounded-lifetime Invitation. | signature-role tamper, future-time, expiry, offer-binding, and chain tests |
| F6-03 — non-Audit delegation is impossible | **Resolved in v7.** Store authorization is scoped-API based and Persona presence is mode-specific. | delegated create/install/edit/reopen over all three modes |
| F6-04 — public authorship/delegation graph conflicts with anonymity claims | **Claim corrected; metadata remains an accepted limitation.** Mode names and UI describe content evidence only. The protocol explicitly discloses that the service sees per-Drop topology and scoped Grant/API publishers. Strong server-side authorship deniability is not claimed. | `AttributionMode`, CLI/web rendering, README and `PROTOCOL-v7.md` |
| F6-05 — reusable Invitation creates a cross-Drop identity | **Resolved for the bounded Invitation/Drop lifetime in v7.** Pairwise API authority is derived after scope/offer discovery; a global claim permits exact retry and rejects another Grant/Drop; installation requires the Invitation to remain live and its note is documented public. | cross-Drop reuse, expired preaccepted install, and lifetime-bound tests; executable v7 model |
| F6-06 — abandoned authorization permanently consumes history | **Resolved in v7.** Pending and committed history are separate; permits expire after ten minutes; only semantic CAS commits history; delegated writers cannot consume the controller reserve. | collector logic, quota/reserve tests, executable v7 model |
| F6-07 — unbounded non-history child storage and certificate spam | **Resolved at the Drop/Grant boundary in v7.** Object/byte/pending quotas cover every child kind, and one transactional active transition reservation is allowed per semantic child. Global operator capacity remains a deployment gate. | store counters/inventory, quota tests, transition-reservation test |
| F6-08 — client deletion omits active children and permits | **Core defect resolved; receipt assurance remains open.** Delete freezes the Head and uses authoritative inventory for persisted/pending children, removes their permits and transition reservations, and requires zero residual active state before Head burial. Expired unconfirmed cross-shard children receive an anchor-specific target fence before inventory retirement, including foreign-locator collisions; ordinary Purge also invalidates removed-child permits. A signed receipt and backup/replica proof remain open. | deletion, purge-permit, crash-fence, and locator-collision regressions; executable/TLA+ models |
| F6-09 — formal models assume missing implementation bindings | **Model correspondence corrected; independent validation incomplete.** v7 models include observed-Head semantic binding, repair, resource/fence states, complete Grant proofs, reuse/time gates, modes, and inventory deletion. TLC and the executable model ran locally; ProVerif was unavailable. | v7 Python/TLA+/ProVerif sources and checked output |
| F6-10 — unbounded keyfile reads and secret residue | **Substantially resolved; ancestor ownership remains an explicit assumption.** Reads are capped at 4 KiB; sensitive CLI, normalized-passphrase, decoded-file, and opened-plaintext buffers zeroize; final symlinks/unsafe modes are rejected; safe atomic writes never chmod an existing shared parent. The code does not prove ownership of every ancestor. | oversized, unsafe-mode, symlink, shared-parent, and secret-handling tests |
| F6-11 — Visibility hash/signature domain reuse | **Resolved by the incompatible v7 domain cutover.** Child hashing, Revision/Visibility signatures and group attestations, all Grant proof roles, derivations, hashes, and AEAD contexts use purpose-specific labels in one complete uniqueness/suffix-tested registry. | `labels.rs`; label inventory and tests |

## Release-gate disposition

| v6 review gate | Status |
|---|---|
| 1. One authoritative child semantic object and repair | Implemented and dynamically tested |
| 2. Real countersigned Grant evidence | Implemented and dynamically tested |
| 3. Operational, honestly named attribution modes | Implemented; metadata limitation explicitly retained |
| 4. Pairwise one-use delegation keys | Implemented with expiry-bounded global claims |
| 5. Resource invariants | Drop/Grant quotas, expiring reservations, one-transition reservation, controller reserve, and repair compaction implemented; global capacity/admission remains external |
| 6. Complete deletion accounting | Active-store inventory deletion implemented; signed exact deletion receipt and backup/replica proof remain open |
| 7. Formal correspondence | Sources aligned; local Python/TLC pass; ProVerif and independent runs remain open |
| 8. Release and deployment assurance | Open: independent builders/audit/trust distribution/witnesses/network privacy/retention review |

## Local verification evidence

- `cargo test --workspace -q`: 477 passed across all test binaries.
- `cargo test -p fubix-proto`: 276 passed.
- `cargo test -p fubix-store`: 17 unit plus 28 integration tests passed.
- `cargo test -p fubix-client --test protocol`: 24 passed.
- `cargo fmt --all -- --check`, `git diff --check`, and workspace-wide Clippy
  with warnings denied passed.
- `cargo audit --deny warnings` found no advisories; `cargo deny --locked check`
  passed advisories, bans, licenses, and sources (with informational duplicate
  dependency warnings).
- Executable v7 model output matches
  `docs/fubix-v7-executable-model-output.txt`.
- Bounded TLC run: 339,584,091 generated, 48,639,900 distinct, depth 33, no
  invariant violation.
- The v6 evidence manifest and all three supplied adversarial-model transcripts
  still match exactly; all six release-policy regressions passed.
- The rebuilt checked-in WASM is 1,127,971 bytes, has SHA-256
  `7b7a1668a8fe24c0f48e1015ab5b0afe50ecb71166e987b38b770df9026e098e`,
  and imports only `fubix::host_random`; the real-Chrome end-to-end run passed
  without console errors.
- Two isolated clean release builds produced identical staged file lists and
  bytes.

ProVerif remains unavailable locally, so no ProVerif pass is claimed.
