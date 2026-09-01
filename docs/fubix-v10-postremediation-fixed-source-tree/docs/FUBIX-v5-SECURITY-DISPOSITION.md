# Fubix v5 review disposition

This document maps every finding in `fubix-v4-security-review.md` to shipped v5
work and remaining external evidence. “Implemented” means source plus regression
coverage in this repository; it does not mean independently audited.

| Finding | Disposition | Evidence |
|---|---|---|
| F4-01 nonce-only Outcome confusion | Implemented | Typed namespaces, full canonical command commitments, shard-local claims, exact durable replay, trusted purge execution records, changed-field and cross-tenant/shard exploit tests. |
| F4-02 no readable post-rotation state | Implemented | Rotation writes and atomically selects a manifest-bound full snapshot; current-epoch-only end-to-end reader test. |
| F4-03 historical epoch/visibility bricking | Implemented | Revision history floor, per-object epoch verification, visibility floor/baseline, and full-root replay across the old chain. |
| F4-04 Visibility not Grant/Persona bound | Implemented | Scope, epoch, Grant commitment, parent manifest/generation and time-source fields plus `verify_authorized` and exact ChildContext checks. |
| F4-05 clear anchor linkage | Accepted explicit leakage | README, client security panel, server/store docs, and protocol leakage budget state that the service can group one Drop's children. Removing it requires a different architecture. |
| F4-06 incomplete formal models | Implemented locally; independent/ProVerif runs pending | New executable, TLA+, and ProVerif v5 models cover nonce, purge, cutover, visibility, revocation, and malicious serving. Python is compared in CI; the checksum-pinned bounded TLC config completed 1,324,934 generated/92,490 distinct states with no violation. ProVerif and independent runs remain pending. |
| F4-07 weak Shamir identifiers/commitments | Implemented | Share v3: 128-bit split ID, 256-bit commitment, three Bech32m lines, 128-bit whole-envelope checksum, substitution/mixing tests. |
| F4-08 no independent release trust root | Verifier implemented; deployment blocked | Multi-operator offline signature threshold and monotonic verifier ship. Independent key custody, publication, matching rebuilders, and update-channel enforcement require external operators. |
| F4-09 no independent witness deployment | UI/protocol implemented; deployment blocked | UI distinguishes application, single pin, and quorum. Proof/quorum/gossip code exists. Independent operators and out-of-band pins are not present in this repository. |
| F4-10 unbounded rotation vs 64 epoch keys | Implemented | Current-state links carry one epoch; cutovers compact history; explicit maximum epoch is 65,535. |
| F4-11 false memory-hard admission claim | Corrected; cross-platform measurements pending | Network admission is consistently described as bounded BLAKE3 CPU work; Argon2id claims remain only for local key wrapping. The dependency-free `admission-benchmark` exercises real solve/verify code; one explicitly non-portable desktop result is recorded, while browser, phone, GPU, and production-server measurements require those external targets. |

## Release blockers that code cannot self-certify

- independent audit of protocol v5 and the implementation;
- independently operated/published reproducible builders and matching artifacts;
- offline signing keys held by distinct organizations and trust policies
  distributed outside the application origin;
- at least two independently operated witnesses with independently distributed
  pins, plus published outage/disagreement exercises;
- independently published TLC and ProVerif (or Tamarin) tool versions,
  commands, and logs (the repository contains only local TLC evidence);
- published browser, phone, GPU, desktop, and production-server admission
  measurements using the supplied real-code benchmark path;
- reviewed production transport, logging, backup, retention, and incident policy.

Until these are satisfied, the repository and UI must not claim independent
release provenance, an independent witness quorum, or completed external formal
verification.

## Local verification result

The remediated protocol-v5 workspace passed 442 locked Rust tests, strict
all-target/all-feature Clippy, formatting, RustSec audit of 291 locked
dependencies, and cargo-deny advisory/license/source policy. Four offline
release-verifier regressions passed. The executable security model matched its
committed output, and the bounded TLC run completed 1,324,934 generated states
(92,490 distinct, depth 10) without an invariant violation.

The release WebAssembly built with exactly the `fubix::host_random` host import.
A real Chromium session booted under the served CSP, created and reopened a v5
Drop, scrubbed the capability fragment, and emitted no console errors. Two clean
isolated release builds produced byte-identical complete staged trees. These are
local engineering checks, not independent publication, custody, operation, or
audit evidence.
