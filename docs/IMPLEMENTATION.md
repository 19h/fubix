# Protocol v6 implementation map

This document describes the source currently in this workspace. Earlier
architectures and audits are historical input. The disposition of every v5
finding is recorded in
[`FUBIX-v6-SECURITY-DISPOSITION.md`](FUBIX-v6-SECURITY-DISPOSITION.md).

## Load-bearing invariants

| Invariant | Enforcement | Regression evidence |
|---|---|---|
| Semantic Head pointers name exact durable children | A semantic CAS consumes one persisted child permit and one persisted `HeadTransition` permit. The certificate binds the exact child bytes, before/after tips, visibility parent, predecessor manifest/generation, authorizing Grant, epoch, and previous certificate. | transition relation unit tests; arbitrary-tip, parentless, incomplete-merge, stale-visibility, broken-chain, and rollback rejection; client protocol tests |
| Clean clients verify the whole semantic ledger | The signed Head manifest commits to the newest content-addressed transition. Opening walks to genesis, verifies every certificate and exact sealed child, and rejects gaps or mismatches. | clean reopen, rollback, transition-chain, and exact-child tests |
| Every reachable tip set remains escapable | `MAX_PARENTS == MAX_HEADS == 32`; merge and rotation require every current tip as a parent. | exact 32-tip merge and rotation tests |
| Long-lived history is resource-bounded before client traversal | The store monotonically reserves at most 2,048 Revision/Visibility objects per Drop, including abandoned authorized writes. Client traversal uses the same bound. | object 2,049 rejection and finite adversarial model |
| Post-cutover scoped reads cannot be bricked by old targets | A current-epoch visibility event targeting authenticated pre-cutover history remains valid, but has no effect on a scoped view whose retained revision set excludes that target. Full-root history still validates it. | `post_cutover_visibility_of_old_history_keeps_scoped_links_usable` |
| Delegation requires consent and reconstructible evidence | A Grant binds version, Drop target, wrapped capability scope, attribution mode, current epoch, parent, grantor Persona, recipient acceptance, validity, rights, and depth. Its complete countersigned body is a content-addressed `GrantEnvelope` child persisted before Head delegation. | Grant mismatch/validity/attribution tests and end-to-end editor grant test |
| There is one authoritative ACL view | Every Head manifest commits to the exact canonical service ACL. Every non-root entry names a verified persisted Grant envelope. Fetch rebuilds private Grant cache state from that ACL; encrypted cache divergence confers no authority. | authority commitment, envelope, ghost-authority, and divergent-cache tests/models |
| Rights describe implemented operations | `TRANSFER` was removed. Delegation, revocation, rotation, merge, expiry, visibility, purge, and delete retain distinct signed operations and rights. | rights canonicalization and operation-label tests |
| Immutable children never self-authorize | `ChildContext` and a two-phase durable permit bind the live anchor, manifest, generation, exact ciphertext, authorizer, right, expiry, and command. A reverse locator index finds and atomically consumes the one exact permit. | stale-anchor, invented-ACL, replay, and concurrent store invariants |
| Idempotency cannot cross commands or tenants | Typed phase namespace plus full canonical command commitment gates replay; execution reloads durable records rather than trusting callers. | changed-field, cross-shard/tenant, purge replay, and killed-process tests |
| Expiry and deletion remain fail-closed | Absolute lifetime never slides; child reads share the live anchor boundary; purge requires complete bounded signed target manifests. | lifetime, tombstone, anchored-child, purge, and durability suites |
| Local key wrapping cannot select hostile costs or expose partial files | Wrapped keyfiles carry a closed KDF profile name. Reads use no-follow regular-file checks. Writes create an owner-only same-directory temporary file, fsync, atomically rename, and fsync the directory. | unknown-profile, symlink, permissions, round-trip, and wrong-passphrase tests |
| Release quorum sees one immutable byte snapshot | The trusted verifier opens the distribution directory without following symlinks, snapshots one manifest/assets/signatures/keys into private owned trees, and verifies signatures and assets only there. | six release-policy regressions, including continuous manifest replacement and symlink refusal |
| Public exposure is not implied by PoW | Create puzzles are locator/body/size/time bound, start at 20 bits, add up to eight size bits, and have fixed-cost verification. Non-loopback listeners are rejected until global storage/egress budgets and one-use admission exist. | admission substitution/transfer/size tests and public-listener config test |
| Populated legacy state is never reinterpreted | Protocol, domain, endpoint, envelope, link, and store-schema namespaces are v6. | schema and legacy-envelope/capability rejection tests |

## Protocol and deployment truth

- `PROTOCOL_VERSION` is 6. Pre-v6 links, objects, requests, local state, and
  populated stores are rejected; no automatic migration exists.
- The service sees the clear control anchor, selected opaque revision digests,
  visibility tip, authority topology, coarse times, and padded sizes. It does not
  receive plaintext or secret locator/content keys.
- Direct HTTP(S) reveals source and timing. This repository supplies no Tor,
  onion, OHTTP, independent witness, independent builder, or separated-operator
  deployment.
- Browser code trusts its origin on every load. Native release verification is
  meaningful only with an independently distributed trust policy and distinct
  offline key custody.
- The executable v6 model is output-compared. The pinned local TLC run exhausted
  176,998,901 generated / 698,648 distinct states at depth 10 without a safety
  violation. The ProVerif model is present but was not executable in this
  workspace because the tool is not installed.

## Operational requirements outside unit tests

Do not publicly expose the loopback service through a reverse proxy. A public
profile remains blocked until persistent global storage and egress budgets,
anonymous one-use or prepaid admission, and representative phone/browser/GPU/
server measurements exist. Sensitive deployment also requires independent
audit, artifact provenance, TLS/logging/backup/retention review, independent
witnesses and pins, and independently published formal-tool runs.
