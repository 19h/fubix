# Protocol v10 disposition of the v9 review

The supplied v9 review artifacts are retained unchanged. Protocol v10 is an
incompatible remediation boundary.

| Finding | Disposition |
|---|---|
| F9-01 | Closed: durable-profile preflight; exact-successor/request-nonce journal before CAS; atomic local anchor after CAS; catalog and post-publish persistence before success; browser host acknowledgements. |
| F9-02 | Closed: recovered checkpoints remain candidates; existing anchors and capabilities are retained; all anchors require exact authenticated ancestry before promotion. |
| F9-03 | Closed as an assurance claim: same-service recovery is always labelled `unanchored; freshness unknown`; witness/quorum classifications require independent evidence. |
| F9-04 | Closed: descriptor authority set, deterministic non-downgrading union, local annotation policy, hard equal-generation fork errors. |
| F9-05 | Closed: epoch derives from immutable creation boundary; recovery detects, removes, and republishes legacy duplicate locations. |
| F9-06 | Closed: native and browser Grant install; native parent-token nested offer/install; exposed delegation depth and quotas. Shelf/account stewardship is explicitly outside Drop-Grant scope. |
| F9-07 | Closed: signed fair per-Grant/class quotas, nested-quota attenuation and shared subtree budgets, controller reserves, no-op coalescing, revoked-subtree compaction, expired failed-CAS child reclamation. |
| F9-08 | Closed as an assurance claim: UI and protocol state the honest-store clock limitation and make no cryptographic real-time claim. |
| F9-09 | Closed: prune on every catalog write, live-boundary retention, short empty tombstones, durable published removal. |
| F9-10 | Closed: purge is named as shredding and controller deletion authenticates without traversing purged semantic history. |
| F9-11 | Closed: releases use the allowlisted clean committed `git archive` export; operational databases are prohibited. |
| F9-12 | Closed: recovery-share output describes the fail-closed threshold, set, index, and key-commitment checks. |
