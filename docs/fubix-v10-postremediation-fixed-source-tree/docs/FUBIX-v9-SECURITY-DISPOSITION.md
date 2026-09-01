# Fubix protocol v9 disposition of the v8 security review

The nine supplied review artifacts were SHA-256 checked against
`fubix-v8-review-manifest.sha256`; all three supplied Python attacks reproduce
their committed output exactly. The manifest also names `xcy.zip`, but that
archive was not supplied with this integration, so its bytes were not
independently rechecked here.

| Finding | v9 disposition | Primary implementation evidence |
|---|---|---|
| F8-01 — historical policy laundering/root substitution | Resolved by exact predecessor and successor authority vectors, typed Grant/revocation evidence, canonical root/tree validation, and one shared protocol predicate used by store and client proof replay. | `HeadAuthorization`, `PolicyTransitionEvidence`, `policy_transition_valid`; policy-laundering regressions |
| F8-02 — higher-generation checkpoint fork | Resolved by exact generation/manifest/policy matching in the authenticated authorization ancestry for open, refresh, Shelf advancement, anchored repair, and later repair readers. Witness observations cannot override ancestry. | `authenticate_authorization_chain`, `observe_authenticated`, repair-evidence ancestry checks; fork regressions |
| F8-03 — authorization-chain liveness mismatch | Resolved with the separate 4096-proof constant enforced by store admission and client replay. The per-Grant object limit is also 4096. | `MAX_AUTHORIZATION_PROOFS`, authorization child budget, boundary regressions |
| F8-04 — formal models overstate or omit implementation behavior | Replaced with v9 models for exact mutable policies, explicit fork graphs/checkpoints/witnesses, proof quotas, malicious selection, and stepwise non-root authorization evidence. | v9 Python, TLA+, and ProVerif sources and checked outputs |
| F8-05 — release source provenance | Resolved as a release control: only clean committed `HEAD` is accepted; manifest v2 binds commit, tree, repository, workflow hash, toolchain, epoch, protocol, package, and assets. This reviewable working-tree handoff is not release-eligible until committed. | staging and release-verification regressions |
| F8-06 — archive hygiene | Resolved by an allowlisted clean committed-source exporter based on `git archive HEAD`; unexpected roots are excluded and committed cache/database paths are refused. | `scripts/export-source.sh` and export regressions |

Protocol v9 remains pre-audit software. Successful local checks establish only
that the checked source and finite models meet these acceptance gates; they do
not create independent review, witness governance, release-key independence, or
production operational assurance.
