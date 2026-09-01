# Fubix protocol v8 disposition of the v7 security review

Date: 2026-08-31

This document maps every finding and required v8 action in
[`fubix-v7-security-review.md`](fubix-v7-security-review.md) to the current
workspace. “Resolved in code” means the cited acceptance defect has a v8
enforcement point and compiled regression. It does not mean independent audit,
formal execution, artifact identity, or production approval.

## Verdict

The two critical integrity failures and two repair failures have code-level v8
corrections. Protocol v8 is deliberately incompatible with v7. The repository
remains **not approved for public or sensitive deployment** because independent
audit, independent witness operation and pin distribution, independently
controlled release roots/builders, reviewed deployment policy, and independent
formal validation remain external.

## Finding matrix

| Finding | v8 disposition | Primary evidence |
|---|---|---|
| F7-01 — stale-child epoch substitution | **Resolved in code.** `ChildSemantic` is the epoch authority; header decoding cross-checks it. Permits, persisted semantics, transition, current manifest, and control state must have the exact current epoch and lineage before CAS. Rotation advances both and atomically quarantines prior-lineage permits. | `v8_rejects_the_pre_v8_child_epoch_substitution_shape`; `honest_store_rejects_a_stale_child_after_epoch_rotation`; executable model |
| F7-02 — transition-authority laundering | **Resolved in code.** Every Head mutation has a persisted, consumed, operation-authorized `HeadAuthorization` binding exact signed predecessor/successor manifests, both policy commitments, the full predecessor ACL, required right, Grant/key/ancestry/validity/revocation, semantic transition, and monotonic epochs. Every capability and delegated delivery preserves the creator's genesis-authority pin; clients replay to that exact root independently of semantic history. | `an_editor_signature_cannot_launder_a_controller_only_repair`; `a_clean_reader_rejects_a_writer_substituted_genesis`; invalid expiry/revocation/ancestor/stale-policy tests; ProVerif source |
| F7-03 — repair is not a permit invalidation barrier | **Resolved in code.** Selection lineage exists in every required object and store record. Repair and rotation advance the lineage and quarantine every unconsumed prior-lineage permit and reservation in the same transaction as Head CAS. Persisted old children cannot be ordinarily selected. | `repair_atomically_quarantines_every_prior_lineage_permit`; historical-import integration test; TLA+ model |
| F7-04 — repair can legitimize rollback | **Resolved for the anchored API; explicitly classified otherwise.** Safe repair verifies local, authenticated trusted-device, and independently witnessed checkpoints against the served predecessor before signing and commits the exact evidence/range. A separate API is named unanchored destructive recovery. | `anchored_repair_rejects_a_withheld_newer_checkpoint_before_signing`; `RepairEvidence`; witness consistency verification |
| F7-05 — witness and release assurances depend on trust roots | **The code/claim boundary is explicit; independent roots remain open.** Release manifests cover every staged asset, encode protocol 8, reject downgrade/same-version substitution, support offline distinct-key threshold policy, and are compared across isolated CI rebuilds. Witness receipts require pinned keys and consistency. Same-administration CI and repository pins are not called independent. | release-policy regressions; canonical manifest verification; SHA-pinned CI; README and protocol boundary |
| F7-06 — formal models omit the attacks | **Model scope corrected; independent validation remains open.** The executable model independently varies every adversarial dimension listed by the review. TLA+ covers repair/permit races and checkpoint floors. ProVerif covers proof-carrying authorization correspondence. Python, bounded TLC, and checksum-pinned ProVerif 2.05 completed locally. | v8 Python/TLA+/ProVerif sources and checked outputs |
| F7-07 — clear metadata reveals membership/authority | **Requirement conflict accepted and product claims corrected.** Documentation distinguishes plaintext confidentiality, cross-Drop unlinkability, within-Drop graph visibility, source anonymity, access-pattern privacy, content attribution, and server-visible API authority. | README security table; `PROTOCOL-v8.md` metadata boundary |

## Required-v8 action trace

| Review action | Implementation |
|---|---|
| One authoritative key epoch | `ChildSemantic.key_epoch`; canonical header cross-check; no independent transition epoch |
| Monotonic selection/repair lineage | `HeadState`, `HeadManifest`, child semantics/bodies, permits, inventory, reservations, transitions, and authorization intent |
| Atomic pre-repair invalidation | `quarantine_prior_lineage_permits` executes inside Repair/Rotation Head transaction |
| Operation-authorized transition signature | `HeadAuthorization` signed under the operation's authorizing API key |
| Verifiable predecessor-manifest chain | Exact signed predecessor and successor in every linked authorization proof; clean-client replay to the capability-pinned genesis authority |
| Historical rights/policy verification | Full canonical predecessor `ServerAuthority` set plus commitments, validity, revocation, ancestry, attenuation, required right, policy/revocation epochs |
| Highest-known repair floor | `RepairAnchors` verification before safe repair signing; exact classified checkpoints in `RepairEvidence` |
| Explicit quarantine range/import | Signed interval and quarantined transition; controller-only fresh `HeadHistoricalImport` snapshot |
| Expanded formal adversary | v8 executable model, TLA+ state model, and ProVerif authorization model |
| Compiled regressions for four supplied exploits | Epoch substitution, authority laundering, repair permit invalidation, and withheld-checkpoint repair tests |
| Hard v7 incompatibility | Protocol/wire/object/label/link/endpoint/local-state/store/release namespaces are v8; pre-v8 stores and objects fail closed |

## Clean-client requirement trace

| Required property | v8 proof/check |
|---|---|
| Genesis trust root | `Capability.genesis_authority` survives read attenuation and HPKE-protected countersigned Grant delivery; generation-one replay requires that exact signer and the root Grant |
| Signer identity and scope | Exact authorization signature/key and Drop scope |
| Required right | Closed operation-to-right mapping in `AuthorizedOperation` |
| Validity, revocation, and ancestry | Full predecessor authority vector, time-window/revocation checks, parent commitment walk, and rights/time attenuation |
| Epoch and repair lineage | Exact predecessor/successor values in manifest and intent; semantic child checks at server and client |
| Exact predecessor and successor | Both signed manifests embedded; commitments, generations, previous link, and every allowed cell delta checked |
| Historical policy state | Predecessor authority commitment and full canonical vector; monotonic policy/revocation epochs |
| Witness floor | Retained checkpoint validation on ordinary open; local/device/witness reconciliation is mandatory on rollback-safe repair |

Authorization validity is evaluated at the exact signed declared time, whose
ordering is checked by clean clients. A witness or independently retained
checkpoint remains necessary to distinguish alternate valid signed forks or
provide an external time/append-only anchor.

## Formal evidence and limits

- The executable v8 model evaluates 147,456 independently generated candidate
  states, accepts 64 at the service predicate, and asserts
  `ServerAccepted && GenesisPinned => CleanClientAccepted`, explicit rejection
  of substituted genesis, authorization at the exact predecessor,
  epoch/lineage equality, repair invalidation, and checkpoint reconciliation.
- Checksum-pinned TLC 1.8.0 completed: 61,524,957 generated states, 27,766
  distinct states, depth 10, zero queued, no error.
- Checksum-pinned ProVerif 2.05 proves both supplied proof-carrying
  authorization correspondence queries; its private `pinnedGenesisKey` models
  the capability trust anchor, and exact result lines are checked in.
- The compiled Rust regression suite exercises all four supplied v7 exploit
  shapes plus a complete writer/server genesis-substitution Drop.

## Final local gate — 2026-08-31

- All 486 Rust unit/integration/target tests pass. Warning-denied Clippy and
  Rustdoc, formatting, locked metadata, script syntax, workflow YAML, and local
  documentation-link checks pass.
- `cargo audit --deny warnings` reports no vulnerability; `cargo deny --locked
  check` passes advisories, bans, licenses, and sources. Its duplicate-version
  trees are informational.
- The supplied 11-file v7 review manifest remains byte-exact. All four supplied
  v7 models and the v8 executable model reproduce their checked outputs exactly;
  all six offline release-policy regressions pass.
- The checked browser WASM is 1,208,956 bytes with SHA-256
  `99a5a14b5db09b1c309016233e11cc6500049f40681263e5b3df5732e77c5f63`
  and imports only `fubix::host_random`. Real Chrome completed create,
  read-back, capability-link reopen, and fragment scrubbing with no console
  error.
- Two isolated release target builds matched byte-for-byte. The canonical
  protocol-8/package-0.8.0 manifest covers all eight required assets and passes
  downgrade-aware verification. Reproducible native hashes are
  `80621f3d4333e7f017d4df12e3ef4fe772aa260119792de2e41f4f5f1e4260fa`
  (`fubix`) and
  `caf71a8b956dcf57ebfd28f42ae9812d1d749c6df399d6580997f5ef775b7650`
  (`fubixd`); the staged WASM hash is
  `d38bfed832c31c6e5ec1799fb7d8fb51759faef103a4c9555b1fa1fbe6e9464d`.

These are local regression and reproducibility results, not independent audit,
operator separation, or publication by independent rebuilders.

## Residual assurance and deployment gates

- independent protocol and implementation audit;
- independently operated witnesses and separately distributed pins;
- independently controlled offline release keys and published matching rebuilds;
- independent execution/review of the formal models, including ProVerif or
  Tamarin;
- reviewed TLS, reverse proxy, logging, backup, retention, and incident policy;
- global storage/egress budgets and abuse controls for a public listener;
- optional Tor/onion/OHTTP or other source-address privacy layer;
- signed deletion receipts and any claim about replicas, backups, or copies.

No confidentiality compromise, signature forgery, AEAD forgery, or key
extraction is claimed by the v7 review or this disposition.
