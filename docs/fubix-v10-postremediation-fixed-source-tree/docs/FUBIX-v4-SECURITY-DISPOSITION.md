# Protocol v4 security disposition

This document disposes the findings in `fubix-v3-security-review.md` against the
v4 implementation. The original review, static-evidence annex, and vulnerable
model remain unchanged as historical inputs.

## Finding disposition

| Finding | Disposition | Enforced evidence |
|---|---|---|
| F3-01 split-Head splicing | Closed in v4 | signed canonical `HeadManifest`; exact typed commitments for all eight cells; predecessor, scope, nonce, change, epochs, both expiries and authorizer binding; per-cell manifest AEAD tags; manifest CAS; historical-cell, relabel, cross-scope and stale-binding tests |
| F3-02 child self-authorization | Closed in v4 | immutable `ChildContext`; empty child ACL; live Head-shard authorization permit; exact manifest/generation/type/body/expiry/Grant binding; Read/unknown/self-registered/stale creates rejected |
| F3-03 attacker-selected Argon2 | Closed in v4 | network challenge contains only bounded difficulty and server seed; exact issued-challenge comparison; one BLAKE3 verification; legacy cost fields rejected; router body/concurrency limits; Argon2 only local |
| F3-04 child expiry divergence | Closed in v4 | all child fetches gate on the current live Head; create expiry cannot exceed current effective expiry; shorten/create authorization serializes on the Head shard; expiry/tombstone rules forbid resurrection |
| F3-05 arbitrary Persona | Closed for the specified attack | root and delegated Grants bind a countersigned Persona; audit Revision signs scope, Grant commitment and parent manifest/generation; exact Grant/Persona/`APPEND` equality is required; server child authorization requires that Grant live at the parent manifest; rotation requires a new countersigned Grant |
| F3-06 artifact provenance | Mechanism implemented; production custody/run evidence still required | pinned toolchain, deterministic staging, two isolated CI rebuilds and byte comparison, canonical all-asset manifest, exact header inventory, SBOM attestations, detached offline Ed25519 signing and downgrade-aware verification |
| F3-07 witness independence | Protocol mechanism implemented; external deployment still required | exact manifest witness anchor, up to eight receipts, 2-of-N hardened policy floor, per-key consistency roots in encrypted Shelf state/recovery, cross-signed release-authorized rotation, gossip split-root detection, precise non-independence caveat |
| F3-08 distributed semantics | Normative relation and executable model implemented; external formal-tool runs still required | `PROTOCOL-v4.md`, finite adversarial Python model, TLA+ state model/config, ProVerif correspondence model, transactional race regressions |

## Release-gate status

| Gate | Source/test status | Production status |
|---|---|---|
| RG-01 aggregate integrity | Pass | Pass after independent review of v4 code |
| RG-02 write authorization | Pass | Pass after deployed endpoint confirms v3 is disabled |
| RG-03 admission safety | Pass | Load-test deployed concurrency/memory ceiling before launch |
| RG-04 expiry | Pass | Verify database backup/replica serving path also uses the live anchor gate |
| RG-05 attribution | Pass | Independent protocol review still required for product claims |
| RG-06 rollback/witness | Code pass | Blocked until at least two genuinely independent operators and out-of-band pins are provisioned |
| RG-07 artifact integrity | Local double-rebuild, signing, downgrade, and verification passes; CI definition present | Blocked until two published rebuild logs match and the offline release key/policy is independently distributed |
| Formal gate | Python finite model pass; TLA+/ProVerif inputs present | Blocked until TLC and ProVerif/Tamarin runs and logs are independently reproduced |

## Verification evidence from this remediation

The committed v4 state-model output is:

```text
aggregate splice candidates rejected: 62
child authorization states checked: 48 (2 accepted)
shorten/create serializations checked: 2
INVARIANTS HOLD: no Frankenstate, read-write escalation, Persona substitution, or post-expiry child fetch
```

The exact remediated workspace passed 432 locked Rust tests, `cargo fmt --check`,
and all-target/all-feature Clippy with warnings denied. The real Chrome path
booted under the served CSP, created and reopened a Drop, scrubbed its capability
fragment, and emitted no console errors. `cargo audit` found no advisory against
291 locked dependencies; `cargo deny` passed advisory, ban, license, and source
policy (while reporting informational transitive duplicate-version warnings).

The deterministic release path was executed locally with Rust 1.90.0. Two clean,
isolated builds produced byte-identical complete release trees. Each canonical
manifest covered eight required artifacts and re-verified, and each WASM audit
found exactly `fubix::host_random`. A temporary Ed25519 key exercised detached
manifest signing and verification; a minimum-version check accepted 0.4.0 and
rejected 0.4.0 when the caller pinned 0.4.1. The temporary key and test artifacts
were removed after the check.

## Honest residual boundary

Source code cannot create organizational independence, safely custody an offline
private key, publish through a separately trusted channel, or prove that a future
CI run occurred. Consequently v4 must remain non-production for the hardened
malicious-origin profile until the external RG-06/RG-07/formal rows above have
real operators, signatures, artifacts, and logs. The ordinary browser profile
continues to trust its application origin and must say so.
