# Fubix protocol v6 security transition contract

Protocol v6 is an incompatible hard cutover from v5. A v5 link, object,
request, cryptographic domain, endpoint, local state file, or populated store is
not interpreted as v6. There is no automatic ciphertext or store migration.

## 1. Exact semantic Head transitions

The current Head manifest commits to the newest immutable `HeadTransition`.
Each certificate is content-addressed and binds:

- the exact predecessor manifest and generation;
- ordered prior and next revision-tip sets and prior/next visibility tips;
- exact child kind, locator, logical digest, sealed-object hash, revision
  parents or visibility parent, child authorization context, Grant commitment,
  epoch, and nonce;
- the previous transition reference.

The service first authorizes and durably persists the Revision or Visibility
child. A second exact permit authorizes and persists its transition certificate.
The semantic Head CAS atomically validates and consumes both permits. Random
tips, parentless non-genesis edits, incomplete merges, stale visibility parents,
replayed permits, and certificates for merely authorized-but-unwritten children
are rejected.

The typed relations are:

- genesis selects the first parentless revision;
- edit replaces one tip with its exact child;
- branch adds exactly one persisted child created against its observed parent
  set while retaining every current tip;
- merge and rotate replace every current tip with one exact all-parent child;
- visibility retains revision tips and advances to the exact next event.

A clean reader walks the transition chain to genesis, verifies every immutable
certificate, loads the exact named child, and independently checks the exposed
relation against decrypted child semantics. The newest signed Head alone is not
accepted as proof of a valid history transition.

## 2. Concurrency and history budgets

Revision parent and Head-tip limits are both 32. Consequently every reachable
tip set can be consumed by one merge or rotation. Sequential stale editors
refresh and rebase on the current tip set; genuine simultaneous winners/losers
preserve the losing durable revision as a branch before deterministic merging.

One Drop may authorize at most 2,048 Revision and Visibility objects. The count
is monotonic and includes abandoned authorizations, so concurrency cannot race
past it. Client traversal uses the same ceiling. This is intentionally below the
protocol's memory/work envelope and turns unbounded authorized-writer denial
into an explicit finite lifetime budget.

## 3. Epoch cutover and visibility

Rotation persists an all-tip full snapshot, then publishes an exact `Rotate`
certificate. The cutover binds the revision floor, visibility floor and resolved
visibility baseline. A current-state link carries only the new epoch key.

After cutover, a correctly signed current-epoch visibility event may refer to an
authenticated prior-history target. A full-root reader verifies and applies it
to full history. A scoped current-state reader verifies the event but ignores
its effect when that target is absent from the retained post-cutover revision
set. Such an action cannot make the scoped link fail to open.

## 4. Countersigned Grant evidence

There is no public bare-record installation path. A delegate first accepts the
complete Grant evidence, then the client seals that canonical Grant as a public
content-addressed `GrantEnvelope` child. The envelope contains the signed offer
and recipient acceptance; the wrapped capability remains HPKE ciphertext. The
envelope must be durably present before `HeadDelegate` can consume its exact
permit and add the derived service authority.

Verification cross-binds the offer version, `Drop(scope)` target, wrapped
capability scope, attribution mode, current content epoch, parent hash, validity
window, attenuation/depth, grantor Persona/signature when Audit attribution is
used, recipient API/Persona keys, and acceptance time. Nested grants verify
against their complete parent evidence and the manifest policy.

## 5. One authority commitment

The signed Head manifest carries the canonical hash of the exact clear service
ACL. Genesis accepts only its one root authority. Every non-root authority names
a persisted envelope and equals the record derived from its verified Grant.
Every CAS proves the old commitment equals stored authority and the new
commitment equals the exact replacement authority.

On fetch, the client verifies this equality, retrieves every non-root envelope,
reconstructs the Grant chain, and derives the exact authority records again.
The encrypted Head Grant cell is a private cache only and is replaced from the
authoritative verified ACL; cache divergence cannot confer authority or brick a
clean client.

## 6. Exact command, child, purge, and lifetime semantics

Every mutation has a typed idempotency namespace and a full canonical command
commitment. A replay returns only the exact phase result. Child authorization and
persistence are separate durable phases. Expiry never extends the immutable
absolute lifetime. Purge/delete reload signed bounded operation records and
account for every anchor-bound target before the Head can be buried.

## 7. Rights surface

The unused `TRANSFER` bit is removed. Changing authority is expressed only by
the implemented, signed, evidence-gated delegation and revocation operations.
Unknown right bits and unsupported operations fail canonical decoding or
authorization.

## 8. Local Recovery-Key files

An encrypted keyfile selects one closed, code-defined KDF profile, never raw
untrusted memory or pass counts. The desktop profile is Argon2id with 256 MiB
and three passes. Reads refuse symlinks and non-regular files. Writes use a
same-directory unpredictable `O_EXCL` temporary file created mode 0600, sync its
contents, atomically rename it, and sync the directory. Failure cleans the
temporary file.

## 9. Immutable release verification

The trusted release entry point opens the distribution directory using
no-follow descriptor-relative traversal. It reads exactly one canonical
manifest and copies each named asset into a private owned snapshot. Signatures
and trust keys are snapshotted separately. All quorum checks use the one
snapshotted manifest; complete asset verification uses only the immutable staged
tree; monotonic state records that same manifest digest. Symlinks and concurrent
path replacement fail closed.

## 10. Admission boundary

Proof of work is a BLAKE3 CPU speed bump, not equitable abuse resistance. The
local/private profile defaults to 20 work bits. A challenge is MAC-bound to the
time bucket, locator, body hash, and exact stored byte count; every additional
power-of-two 64 KiB unit adds one bit up to eight bits. Concurrency defaults to
64 requests.

The server rejects non-loopback listeners even with stronger puzzles. Public
exposure, including through a reverse proxy, is unsupported until persistent
global storage/egress budgets, anonymous one-use or prepaid blind admission, and
representative device/attacker benchmarks exist. PoW alone is never presented
as the missing public-deployment gate.

## 11. Models and assurance limits

- `formal/fubix-v6-executable-model.py` injects arbitrary authorized child and
  pointer messages, validates edit/branch/merge/rotate/visibility relations,
  cutover visibility behavior, ACL/cache divergence, envelope requirements,
  and the history budget. Its output is checked in.
- `formal/FubixV6.tla` models the same arbitrary-message boundary and safety
  invariants. The pinned local TLC run exhausted 176,998,901 generated and
  698,648 distinct states at depth 10 without violation.
- `formal/fubix-v6-auth.pv` states exact child persistence/transition and Grant
  countersign/envelope/authority correspondence queries. ProVerif was not
  installed here, so no local execution is claimed.

These are engineering evidence, not an independent audit or formal proof of the
unbounded implementation. Independent runners must publish tool versions,
inputs, and complete logs before release assurance can rely on them.
