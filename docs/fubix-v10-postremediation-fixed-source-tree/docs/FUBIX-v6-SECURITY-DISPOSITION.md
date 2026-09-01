# Fubix v6 review disposition

This document maps every finding in `fubix-v5-security-review.md` to the v6
implementation and remaining external gates. “Implemented” means source plus
local regression evidence, not independently audited.

| Finding | Disposition | Evidence |
|---|---|---|
| F5-01 arbitrary Head pointers | Implemented | Immutable content-addressed transition chain; two-phase exact persisted-child and certificate permits; typed genesis/edit/branch/merge/rotate/visibility relations; service-side atomic consumption; clean-reader full-chain verification; random-tip, parentless, incomplete-merge, rollback, stale-visibility, and broken-chain tests. |
| F5-02 32 heads / 16 parents | Implemented | `MAX_PARENTS` equals `MAX_HEADS` (32); exact 32-tip merge and rotation regressions. |
| F5-03 post-cutover old visibility target | Implemented | Scoped readers verify but ignore effects on targets absent from retained current state; full-root validation remains fail-closed; end-to-end regression. |
| F5-04 bare Grant insertion | Implemented | Public `record_grant` removed. Installation requires verified countersigned evidence, durable exact `GrantEnvelope` persistence, then an evidence-derived `HeadDelegate` CAS. |
| F5-05 Grant semantic mismatch | Implemented | Exact version, Drop target/wrapped scope, attribution, current epoch, parent, grantor Persona/signature, recipient acceptance/time, rights, depth, and validity checks. |
| F5-06 authority/cache divergence | Implemented | Signed manifest commits to the canonical clear ACL; every non-root entry is rederived from a complete envelope; fetch reconstructs private cache from the verified ACL; genesis ghost authorities rejected. |
| F5-07 unbounded traversal denial | Implemented as finite protocol budget | Store monotonically limits Revision/Visibility authorizations to 2,048 per Drop; client traversal uses the same bound; object 2,049 is rejected. |
| F5-08 release mutable-path mixing | Implemented | Descriptor-relative no-follow reads, one manifest snapshot, private owned asset/trust snapshots, and same-snapshot monotonic state; six regressions include continuous manifest swapping and symlink refusal. |
| F5-09 narrow formal models | Implemented locally; independent execution pending | v6 Python/TLA+/ProVerif models accept arbitrary authorized messages and express exact transition, persistence, envelope, ACL, cache-divergence, cutover, and budget properties. Python output matches; local TLC exhausted 176,998,901 generated / 698,648 distinct states, depth 10, without violation. ProVerif is unexecuted locally. |
| F5-10 hostile keyfile costs/non-atomic writes | Implemented | Closed KDF profile, 256 MiB/3-pass desktop Argon2id, no-follow regular-file reads, 0600 create-new temporary, fsync/atomic rename/directory fsync, cleanup; unknown-profile and symlink tests. |
| F5-11 unused `TRANSFER` | Removed | Right bit, masks, iteration, and claims removed; authority changes use signed delegation/revocation only. |
| F5-12 weak public PoW | Public profile blocked; defense-in-depth strengthened | Default baseline raised to 20, exact size adds up to eight bits, size is challenge-bound, concurrency reduced to 64. Non-loopback listeners are rejected until global budgets and one-use admission exist. Reverse-proxy exposure remains expressly unsupported. |
| F5-13 unused GrantEnvelope | Implemented | Complete countersigned Grant bodies are public content-addressed immutable children; exact envelope permits gate delegation; clean fetch retrieves and verifies every chain element. |

## Residual release and deployment blockers

- independent audit of protocol v6 and implementation;
- independently held offline release keys, distributed trust policy, matching
  reproducible builders, and enforced update channel;
- independently operated witnesses with out-of-band pins and published
  disagreement/outage exercises;
- independent TLC and ProVerif/Tamarin executions with complete logs;
- reviewed TLS, reverse-proxy, logging, backup, retention, and incident policy;
- any source-anonymity/operator-separation deployment;
- persistent global storage/egress budgets, anonymous one-use or prepaid blind
  admission, and phone/browser/GPU/server cost measurements before any public
  exposure.

The server intentionally refuses a non-loopback listener. Binding it to
loopback and exposing it through a proxy does not evade the security requirement;
it creates an unsupported public deployment.

## Local evidence status

The final v6 tree passed 453 Rust tests, strict all-target/all-feature Clippy,
formatting/diff checks, JavaScript and shell syntax checks, RustSec audit of 291
locked dependencies, and cargo-deny advisory/license/source policy. Six offline
release-verifier regressions passed. The release WebAssembly rebuilt with only
the expected `fubix::host_random` import. A real Chromium session loaded under
the served CSP, created and reopened a v6 Drop, scrubbed the capability fragment,
and emitted no console errors.

The checked-in finite model matches its output. The final pinned TLC 1.8.0 run
exhausted 176,998,901 generated / 698,648 distinct states at depth 10 without a
safety violation. ProVerif was unavailable and remains unexecuted. All results
above are local engineering checks and must not be presented as independent
review, publication, custody, or operator evidence.
