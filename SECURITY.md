# Security Policy

## Supported Versions

Only the current Protocol v10 (`0.10.x`) branch is actively maintained and receives security fixes. Earlier protocol versions (`v1`–`v9`) are intentionally incompatible and unsupported.

| Version | Supported |
| --- | --- |
| `0.10.x` (Protocol v10) | Yes |
| `< 0.10.0` | No |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected cryptographic, protocol, authorization, storage, or browser security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories on the canonical repository (`https://github.com/19h/fubix/security/advisories/new`) or by contacting the maintainers privately with:

- Affected crate(s), component(s), or deployment profile (`fubix-proto`, `fubix-store`, `fubix-server`, `fubix-client`, `fubix-cli`, `fubix-web`, `fubix-witness`, or `web/`).
- Exact commit hash (`git rev-parse HEAD`) and Rust toolchain version.
- Minimal reproduction steps, proof of concept, or formal counterexample.
- Impact assessment relative to the documented threat model in `docs/PROTOCOL-v10.md` and `docs/IMPLEMENTATION.md`.

### Response Expectations

- **Acknowledgement**: within 3 business days.
- **Triage & severity classification**: within 7 business days.
- **Coordinated disclosure**: we aim to publish fixes, regression tests, and release advisories before public disclosure, normally within 30–90 days depending on complexity.

## Threat Model Boundaries (Non-Vulnerabilities vs. In-Scope)

See `docs/PROTOCOL-v10.md` and `docs/IMPLEMENTATION.md` for full normative boundaries. In summary:

- **In scope**: plaintext/key recovery without capability keys, authorization bypass or policy laundering, rollback below a pinned local/witnessed checkpoint, unauthenticated server resource exhaustion (disk/RAM/FD/CPU), browser XSS/Trusted Types bypass, client local-store/keyfile privilege escalation, release-verification bypasses, and cross-shard deletion/collector invariants.
- **Explicitly out of scope for code alone**: a hostile browser serving origin modifying JS/WASM on load, compromised client devices, traffic analysis on direct clearnet connections without Tor/OHTTP, or unprovable offline copies held by replicas/backups/recipients.

## Verifying Releases

Always verify release artifacts with `./scripts/verify-trusted-release.py` using an independently distributed offline Ed25519 multi-operator threshold policy and monotonic state file. See `docs/operations/RELEASE-CEREMONY.md`.
