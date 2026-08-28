# Fubix protocol v4 security transition contract

Protocol v4 is an incompatible hard cutover. A v3 link, object, request, local
state file, catalog address, cryptographic domain, or endpoint is not interpreted
as v4. There is no automatic ciphertext migration.

## 1. Canonical aggregate Head

Every accepted Head has exactly one canonically encoded, Ed25519-signed
`HeadManifest`. Its signature covers:

- protocol/suite version and opaque Drop scope;
- generation, exact predecessor-manifest digest, and fresh transition nonce;
- the one permitted semantic change kind;
- typed commitments to all eight exact ciphertext cells: generation, immutable
  policy, selection, visibility, content epoch, effective expiry, Grants, and
  witness receipts;
- content epoch, effective expiry, and immutable maximum expiry in clear form;
- the last independently witnessed manifest anchor;
- authorizing Grant ID and API verification key.

Every encrypted cell additionally has a secret-key AEAD tag whose associated
data contains the new manifest digest, locator, and typed cell identifier. A
reader accepts a Head only after checking the manifest signature, scope, all
exact commitments, all cell bindings, decrypted/header equality, lifetime
invariants, and equality between the manifest authorizer and the decrypted
Grant record.

For a non-genesis transition from `M(g)` to `M(g+1)`:

```text
M(g+1).generation = M(g).generation + 1
M(g+1).previous   = H(canonical(M(g)))
changed cells     = { generation, M(g+1).change }
unchanged cells   = byte-identical ciphertexts
request.expected_manifest = H(canonical(M(g)))
request.expected_generation = g
```

The store compares the old and new signed manifests and exact ciphertexts in
one write transaction. A request operation, rights check, and declared change
kind must agree. Same-generation manifest disagreement is a split view, not a
valid alternative representation.

## 2. Immutable child authorization

A Revision, Attachment, Visibility event, or Grant envelope never registers its
own authority set. Its authenticated `ChildContext` binds:

```text
anchor Head locator
Drop scope
current Head manifest digest and generation
authorizing Grant ID and stable Grant/Persona commitment
```

Creation linearizes in a transaction on the anchor Head shard. That transaction
requires the Head to be present and live, the supplied manifest/generation to be
current, the request signature to verify under the named non-revoked Grant, the
Grant to carry the right required by the exact object kind, a fresh request
nonce, and the requested expiry to be no later than the Head's effective
expiry. Only the resulting internal permit may write the child on its locator
shard. A durable accepted permit is replayable after a crash because it records
an operation already linearized; it is not new authorization.

The required rights are `APPEND` for Revision/Attachment, `HIDE` for Visibility,
and `DELEGATE` for GrantEnvelope. Catalog slots and genesis Heads use separate
self-registration rules. Every other unanchored create is rejected.

## 3. Expiry group and clock precedence

All Drop children inherit one management and availability group anchored by the
Head. Child ciphertext may be retained until the immutable maximum so that a
legitimate extension within that maximum can make it available again, but every
fetch first checks the live Head. Therefore shortening the Head gates existing
children without rewriting or linking their stored expiry metadata.

| Decision | Authoritative value | Rule |
|---|---|---|
| Mutation/create liveness | server receipt clock | reject at or after effective expiry |
| Child maximum | Head creation lifetime | immutable; never moves |
| Child effective availability | current live Head | unavailable at or after Head expiry |
| Grant exercise | server receipt clock plus current Head ACL | `valid_from <= now < valid_until`, not revoked, required right present |
| Catalog retention | server clock | catalog-specific maximum; never evidence that a Drop is live |
| Revision timestamp | client claim | display/ordering metadata only; never authorization |
| Witness timestamp | witness claim | useful only under a pinned key and consistency proof; never overrides server expiry |
| Tombstone removal | server clock at immutable maximum | prevents resurrection before the original lifetime boundary |

A shorten/create race is serializable at the Head authorization transaction. If
create linearizes first, the later shorten immediately gates the child. If
shorten linearizes first, the create must name the new manifest and fit its new
expiry. A Head cannot be extended after it has actually expired because no
mutation passes the liveness check.

## 4. Audit attribution

The countersigned Grant fixes the delegate API key, Persona, rights, scope,
validity, parent, and depth. Its stable attribution commitment deliberately
excludes only the later revocation bit so historical authorship does not vanish
when future authority is revoked.

An audit Revision signature covers Drop scope, Revision ID and parents, payload
kind and payload, attachments, content epoch, Grant ID and commitment, exact
parent Head manifest/generation, Persona, alias version, and claimed client
time. The Revision's Persona must exactly equal the Persona in the retained
Grant and that Grant must carry `APPEND`. The server separately requires that
the same Grant be live against the named parent manifest when it authorizes the
child create. Invalid attribution aborts history reconstruction.

There is no implicit Persona rotation within a Grant. Rotation is represented by
a new countersigned Grant with a new Grant ID and Persona; a Revision that merely
substitutes a key is rejected. Group-ambiguous and unattributed modes remain
separate protocol modes and make no audit-identity claim.

## 5. Admission

Anonymous admission uses a server-MAC-derived, object/body/time-bucket-bound
challenge and a BLAKE3 leading-zero proof. The only requester-supplied solution
field is a nonce. Verification performs exact equality with the current or
immediately previous server-derived challenge before exactly one fixed-size hash.
Difficulty is bounded to 32 bits. Legacy Argon2 work-factor fields fail canonical
decode. Argon2 remains only in local passphrase wrapping, outside the network
request path. Server body and concurrency limits bound parallel admission work.

## 6. Checkpoints and witnesses

Local checkpoints persist the exact signed Head-manifest digest, generation,
Grant-state hash, immutable maximum, observation time, and every verified signed
witness root. Older generations and different manifests at an already observed
generation fail before history traversal.

A witness leaf is the exact signed aggregate predecessor-manifest digest plus its
generation. A witness transition embeds up to eight independently signed
inclusion/consistency receipts and sets the signed `witness_anchor` to its exact
predecessor. Later transitions must carry that anchor and receipt cell unchanged.
This avoids recursion while retaining a signed ancestry anchor.

`WitnessPolicy::hardened` rejects fewer than two distinct out-of-band pins or a
quorum below two. Verification counts at most one receipt per pinned operator,
checks inclusion and signature, and checks append-only consistency against each
locally retained root. Key rotation requires old-key/new-key cross-signatures, a
monotonic sequence, activation time, and the digest of an independently trusted
release manifest. Signed-root gossip comparison reports same-key equivocation.

These mechanisms do not prove that two configured services are independently
owned. A deployment may claim `independent witness 2/N` only after operator and
trust-root separation are established outside the application origin.

## 7. Release integrity

The release pipeline uses Rust 1.90.0, `Cargo.lock`, remapped source paths,
disabled incremental compilation, stripped symbols/build IDs, fixed
`SOURCE_DATE_EPOCH`, isolated target directories, and canonical all-asset
manifests. The manifest covers both native binaries, WASM, JavaScript, HTML, CSS,
SVG, and the exact server security-header inventory; SBOMs are included when
present. Verification rejects noncanonical manifests, hash/size mismatch,
unsigned extra files, protocol mismatch, and a version below the caller's pinned
minimum.

CI builds on two isolated runners and recursively compares complete trees. A
release operator signs `release-manifest.json` with an offline Ed25519 key, and
CI publishes a separate keyless provenance attestation. Neither mechanism makes
the ordinary browser origin trustworthy: hardened use requires a native bundle,
an offline trust root obtained outside that origin, monotonic local version
state, and successful signature plus asset verification before importing a
capability.

## 8. Executable and symbolic models

- `docs/fubix-v4-state-model.py` exhaustively checks the bounded splice,
  child-authority, Persona, expiry, and race cases and has committed output.
- `formal/FubixV4.tla` specifies the aggregate transition/child-create relation
  and safety invariants; `formal/FubixV4.cfg` supplies a finite state space.
- `formal/fubix-v4-auth.pv` states child-storage and Grant/Persona correspondence
  queries in a Dolev–Yao model.

The Python model is executed in this repository's verification. TLC and ProVerif
results must not be claimed until those external tools are installed and their
logs are published.
