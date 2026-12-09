# Protocol v10 implementation map

This document describes the source currently in this workspace. Earlier
protocol and review artifacts remain historical evidence. The disposition of
every v9 finding is recorded in
[`security-review/FUBIX-v10-SECURITY-DISPOSITION.md`](security-review/FUBIX-v10-SECURITY-DISPOSITION.md); the
v10.1 transaction-review disposition is
[`security-review/FUBIX-v10.1-TRANSACTION-DISPOSITION.md`](security-review/FUBIX-v10.1-TRANSACTION-DISPOSITION.md),
the later purge-state-machine disposition is
[`security-review/FUBIX-v10.1-PURGE-REMEDIATION-DISPOSITION.md`](security-review/FUBIX-v10.1-PURGE-REMEDIATION-DISPOSITION.md),
the addressed-tree follow-up is
[`security-review/FUBIX-v10.1-ADDRESSED-SECURITY-DISPOSITION.md`](security-review/FUBIX-v10.1-ADDRESSED-SECURITY-DISPOSITION.md),
and the normative security transition is [`PROTOCOL-v10.md`](PROTOCOL-v10.md).

## Load-bearing invariants

| Invariant | Enforcement | Regression evidence |
|---|---|---|
| Reported mutation has a durable exact request and successor | Native and browser clients persist an encrypted `PendingMutation` containing the complete canonical signed CAS request, nonce, predecessor, and exact successor before any send. No post-send reply—including `Accepted` or a valid rejection—clears it. An apparent acceptance is followed by an authenticated fetch from the retained predecessor. Recovery validates every binding; replays identical bytes only at the exact predecessor; and durably records the exact highest authenticated observation—successor or later descendant—before journal retirement. Unavailable, corrupt, and forked intents remain prepared. Local anchoring is idempotent, one pending Head mutation per Drop is enforced transactionally, and publication/post-publish persistence precede visible success. | exact-byte predecessor replay; commit-then-every-rejection; false acceptance; exact-successor, exact-descendant, fork, unavailable, corrupt-journal, and double-anchor crash regressions; executable and TLA+ models |
| Recovery never substitutes authority | The journal capability validates and replays its immutable signed request; the caller capability independently opens, refreshes, and remains on the returned `Drop`. | Control journal replayed through a Read link, followed by exact capability equality assertion |
| Browser acknowledgements cross a fenced transaction boundary | One `fubix.writer.v10` Web Lock spans the complete operation where available. Every browser uses the authoritative `fubix.writer-fence.v10` IndexedDB record: acquisition increments its revision, heartbeats renew a bounded lease, and every store/remove checks the owner and revision in the same strict-durability transaction. Malformed fence records fail closed. WASM stages pending/Shelf state, awaits the host's transaction `complete` event, then changes memory. | injected prepare, Shelf, destructive-terminal, and clear failures; writer serialization; malformed/stolen-fence rejection; live-browser harness |
| Native Shelf writes are command-wide fenced transactions | A filesystem writer lock is held from the command's first local read through preparation, transmission, authentication, anchoring, publication, and final journal write. Every Shelf save compares and increments a monotonic redb revision in the same transaction and rejects checkpoint regression or equal-generation forks. | shared-handle lease and stale read-modify-write regression tests |
| Shelf advancement requires typed ancestry evidence | Public `record`/import is equality-only for a retained checkpoint. `AuthenticatedObservation` is opaque outside the client and carries the exact manifest map produced by authorization-chain replay; only `record_authenticated` can advance a generation. | untrusted-record rejection plus authenticated-record advancement; checkpoint-fork suite |
| Child epoch has one authority | `ChildSemantic.key_epoch` is authenticated and the enclosing header must match. Store CAS compares persisted semantics, permit, transition, current manifest, and control state. | pre-v10 substitution decode test; honest-store stale-child-after-rotation test |
| Selection lineage is exact | Head state/manifest, child semantics/body, permits, inventory, reservations, transition, and authorization intent all carry the lineage. Ordinary operations require equality; Rotation and Repair advance exactly once. | store lineage tests; executable and TLA+ models |
| Repair/rotation is a linearization barrier | The Head transaction calls `quarantine_prior_lineage_permits`, releases prior reservations/accounting, and marks persisted prior-lineage children quarantined. | `repair_atomically_quarantines_every_prior_lineage_permit` |
| Every Head mutation proves historical authority | A persisted `HeadAuthorization` binds exact signed predecessor/successor manifests, both full authority vectors, typed policy evidence, operation/right, authorizer, validity/revocation/ancestry, transition, and monotonic epochs. Store verification and consumption are atomic with CAS. | policy-laundering, root-substitution, expired/revoked/ancestor/stale-policy tests |
| Clean clients do not trust server history authorization | `Capability.genesis_authority` is preserved by read attenuation and countersigned Grant delivery. `verify_authorization_chain` follows every proof below semantic Repair/Historical Import boundaries to that exact root signer and checks nondecreasing declared times. | client open/reopen suite; laundering and substituted-genesis regressions |
| Manifest deltas are operation-exact | `manifest_delta_valid` permits only the cells and policy/epoch counters assigned to each closed `AuthorizedOperation`. | authorization unit suite and store transition tests |
| Every retained checkpoint is an exact ancestor | Open, refresh, Shelf advancement, and repair replay the authorization manifests and match exact generation, manifest digest, and policy hash. A higher alternate fork and conflicting same-generation anchors fail even if witnessed. | checkpoint-fork and dual-witness regressions; v10 model |
| Anchored repair cannot sign below known state | `open_for_repair` validates local, trusted-device, and independently witnessed checkpoints against exact authenticated ancestry before yielding the safe repair handle. Future readers repeat that check for committed `RepairEvidence`. | withheld-newer-checkpoint and repair-fork tests |
| Unanchored repair makes no rollback claim | Separate `open_for_unanchored_destructive_recovery` and `repair_unanchored_destructive` APIs; the safe `repair` method is unavailable without anchors. | damaged-history recovery integration tests |
| Quarantined material needs fresh import | `HeadHistoricalImport` is controller-only and creates a new parentless snapshot in the current epoch/lineage; it never revives an old permit or ciphertext. | `quarantined_history_requires_a_fresh_controller_import` |
| Public/private topology cannot disagree | Revision and Visibility topology exists in authenticated `ChildSemantic`; dedicated open paths reconstruct and cross-check the encrypted object. | semantic mismatch and transition relation tests |
| One semantic child cannot fund certificate spam | One transactional transition reservation exists per child and is released on success, cancellation, expiry, purge, quarantine, or deletion. | transition reservation and quarantine tests |
| Every reachable tip set remains escapable | `MAX_PARENTS == MAX_HEADS == 32`; Merge and Rotation require every current tip as parent. | exact 32-tip merge and rotation tests |
| Grant evidence proves scoped recipient consent | Complete signed Invitation, grantor offer, Invitation-key proof, fresh scoped-key proof, bounded times, one-use claim, and optional Audit Persona evidence are verified. | Grant signature-role, expiry, reuse, and chain tests |
| There is one authoritative policy view | Every Head commits the canonical service ACL; every non-root entry names verified persisted Grant evidence. Policy and revocation epochs are signed and operation-monotonic. | authority commitment, ghost-authority, revocation, and proof tests |
| Authorization liveness matches store admission | Authorization replay and transactional store admission share `MAX_AUTHORIZATION_PROOFS = 4096`, independently of semantic history. | exact boundary tests and v10 executable model |
| Storage is resource-bounded | Pending permits expire; committed and pending history are separate; Drop/Grant byte/object/permit ceilings and controller reserves are transactional. Per-Grant class ceilings are signed and fair by default; nested quotas attenuate, and descendants are also charged to their top-level delegation-subtree budget. | quota, nested-budget, expiry, collector, large-history, and model tests |
| Releases bind immutable source | Staging requires clean committed `HEAD`; manifest v2 binds commit, tree, repository, workflow hash, toolchain, epoch, versions, and assets. Source export allowlists roots from `git archive HEAD` and refuses committed caches/databases. | release-policy and clean-export regressions |
| Whole-Drop deletion is inventory-driven and exactly recoverable | Delete atomically freezes the Head with a server-owned inventory, cancels reservations, fences cross-shard locators, records per-target dispositions, and buries the Head only after exact removed/missing accounting. The store autonomously resumes durable operations after restart and retains terminal replay state through `absolute_max_expiry`; the client persists the authoritative receipt before retiring its journal. | deletion, lost/falsified-reply replay, target-disposition crash boundary, terminal-retention, native/browser journal, tombstone, collision, and model tests |
| New retained-Drop purge is fail-closed | `NEW_RETAINED_DROP_PURGE_ALLOWED` is false. `Drop::purge`, `Drop::purge_history`, `Session::prepare_destructive`, CLI dispatch, the generic Purge RPC, and direct Store authorization reject new Purge creation before snapshot construction, Head mutation, journal persistence, randomness, network I/O, freeze, or deletion. Exact replay and server-owned completion of already-durable operations run before or independently of the creation gate. Delete is a distinct inventory-owned operation and remains enabled. | no-side-effect client tests; CLI source-order test; direct RPC and Store custom-client tests; existing-operation crash/replay test; retained-purge boundary model |
| Collection is bounded, fair, recoverable, and cleanup-isolated | Persistent cursors rotate object, permit, destructive-work, and purge-expiry scans past frozen or unavailable prefixes. Budgets are validated and charged in target units. Pass errors are deferred across unrelated work and retried after backoff. Terminal receipts are recoverably replicated to participating target shards, so local cleanup requires exact evidence but is never globally gated by another operation. Startup repair validates and repairs every derived destructive index/cursor relation. | frozen-prefix, no-spin, corrupt-operation rotation, target-budget, terminal-evidence isolation, consistency-repair, schema-migration, and executable-model tests |
| Populated legacy state is never reinterpreted | Protocol, endpoint, envelope, link, local-state, release-manifest, store-schema, and cryptographic-domain namespaces are v10. | schema, label uniqueness/suffix, envelope/link, and release tests |

## Protocol and deployment truth

- `PROTOCOL_VERSION` and the store schema are 10. Pre-v10 links, objects,
  requests, local state, release manifests, and populated stores are rejected;
  no automatic migration exists.
- The service sees the control anchor, exact within-Drop membership and public
  topology, current selections, scoped authority graph, coarse times, and
  padded sizes. It does not receive plaintext or secret locator/content keys.
- Authorization proof time is a signed client assertion checked for chain
  order and Grant validity, not an external trusted timestamp. Alternate valid
  signed forks require independent checkpoints or witnesses to distinguish.
- Direct HTTP(S) reveals source and timing. This repository supplies no Tor,
  onion, OHTTP, independent witness, independent builder, or separated-operator
  deployment.
- Delete's request-bound terminal receipt proves that the honest active store
  committed its terminal record and Head tombstone. It is not a server-signed
  third-party attestation; replica erasure, backup expiry, malicious-store
  honesty, and recipient-copy erasure remain remotely unprovable.
- Browser code trusts its origin on every load. Native release verification is
  meaningful only with independently distributed policy and offline key
  custody. Same-administration CI rebuild jobs are not independent trust roots.
- The executable v10, false-rejection, descendant-anchor, local-writer,
  delete-journal, and browser-durability models are checked in verification.
  Checksum-pinned TLC 1.7.4 exhausts 12,336,121 generated / 894,648 distinct
  states at depth 23 with no
  error. Checksum-pinned ProVerif 2.05 proves both v10 correspondence queries;
  neither result is inherited from v9.

## Operational requirements outside unit tests

Do not expose the loopback service through a reverse proxy. A public profile
remains blocked until persistent global storage and egress budgets, one-use or
prepaid admission, and representative device measurements exist. Sensitive
deployment also requires an independent audit, artifact provenance, TLS,
logging, backup and retention review, independent witnesses and pins, and
independently published formal-tool runs.
