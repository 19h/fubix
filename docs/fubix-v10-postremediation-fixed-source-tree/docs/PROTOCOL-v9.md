# Fubix protocol v9 security transition contract

Protocol v9 is an incompatible cutover from v8. Protocol code points, wire
endpoints, capability fragments, cryptographic domains, local browser state,
the store schema, package versions, and release manifests all use v9
namespaces. A v8 Drop is never reinterpreted as v9; plaintext can enter only
through an explicit controller-authorized fresh import.

This transition incorporates every finding in the supplied v8 adversarial
review. The archived review and its executable attacks remain unchanged as
evidence of the prior boundary.

## Historical authorization and policy

Every Head mutation has one immutable `HeadAuthorization`. The proof carries:

- exact signed predecessor and successor manifests;
- exact canonical predecessor and successor `ServerAuthority` vectors;
- the operation, required right, authorizer key, time, epochs, lineage, and
  preceding proof reference;
- typed policy evidence: no evidence for an unchanged policy, the complete
  countersigned `Grant` for one delegation, or the exact Grant identifier for
  one revocation.

`fubix-proto::objects::policy_transition_valid` is the shared store/client
predicate. It requires a single canonical controller root, pins that root
through exact unchanged records, validates every parent/attenuation/validity
edge, verifies the new Grant's two-sided evidence and envelope-derived record,
and permits only the exact operation-specific delta. Non-policy operations
require byte-for-byte equal authority vectors. Clean replay carries the exact
successor vector into the next proof and terminates only at the
capability-pinned genesis key.

## Checkpoint ancestry and repair

A checkpoint commits to an exact generation, signed manifest digest,
service-visible authority-policy digest, immutable lifetime, observation time,
and retained witness tree heads. Numeric generation is only a floor check; it
is not ancestry evidence.

Open, refresh, Shelf advancement, and anchored repair replay the authorization
chain and require every retained local, device, and witnessed checkpoint to
match the exact manifest and policy at its generation. Two different anchors at
one generation are a fork and fail closed. A higher-generation alternate branch
also fails, even if it reaches the same genesis and an append-only witness has
logged both branches. Witness consistency supplements, but never replaces,
manifest ancestry.

`RepairEvidence` checkpoints are checked before signing and again by future
readers against the authenticated authorization-manifest map. If ancestry
cannot be proved, only the explicitly named unanchored destructive recovery API
is available; it makes no rollback-safety claim.

## Resource agreement

Semantic history remains independently bounded by `MAX_HISTORY_OBJECTS`.
Authorization replay uses `MAX_AUTHORIZATION_PROOFS = 4096`. The store checks
the same bound transactionally when admitting a Head-authorization child, so it
cannot honestly create a proof chain that clean clients reject for length. The
obsolete 512-object per-Grant cap is raised to the Drop-wide 4096-object cap;
Drop-wide object and byte limits, per-Grant byte limits, pending limits, and
controller reserves remain enforced.

## Release provenance and source exports

Release staging rejects dirty or uncommitted trees and rejects a supplied
revision that differs from `HEAD`. Manifest version 2 binds the source commit,
commit-tree identifier, repository, `SOURCE_DATE_EPOCH`, Rust compiler, linker,
build-workflow SHA-256, package/protocol versions, and every shipped asset.
Independent rebuilds must compare canonical manifests and asset bytes before
offline threshold signing.

`scripts/export-source.sh` exports an explicit set of source roots from
`git archive HEAD`. It excludes unlisted top-level content and refuses committed
cache or database paths, so `.git`, untracked work, and operational state do not
enter the source release.

## Formal scope and evidence boundary

The v9 executable model includes exact mutable policy states, illegal temporary
policy/root replacement, explicit manifest forks, exact checkpoints, a witness
that observes both branches, and store/client proof-quota agreement.
`FubixV9.tla` models policy steps, a branchable manifest graph, retained exact
anchors, supplemental witnesses, and the shared proof bound. The v9 ProVerif
model uses the actual stepwise trust shape: historical manifests are signed by
their operation authorizers and delegation evidence is countersigned by the
grantor and delegate; it does not assume the root directly signs every proof.

These models are bounded abstractions, not proofs of the Rust implementation.
The checked Rust regressions, model-output diffs, release tests, and independent
tool runs are separate gates. Independent witness and release trust roots still
have to be distributed outside the service/repository administration boundary.
