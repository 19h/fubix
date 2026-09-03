# FUBIX protocol v10.1 addressed-tree security disposition

New retained-Drop Purge creation is fail-closed. Snapshot cutover and exact
destructive intent do not yet share one durable client/server linearization
point, and targeted removal does not have semantics consistent with replacing
the entire visible history floor.

The policy is enforced in the public Drop APIs, Session plan construction, CLI,
generic Purge RPC, and direct Store authorization before side effects. Exact
replay and autonomous continuation of already-durable operations remain enabled,
as does separately typed, server-inventoried whole-Drop Delete.

The collector no longer globally stops ordinary expiry while one destructive
anchor is frozen. It continues bounded unrelated work and defers only
cross-shard purge-proof cleanup that cannot independently prove terminal state.

A future retained-purge protocol must atomically bind predecessor state, exact
cutover, complete inventory, signed operation, freeze, cursor, receipt, history
floor, and clean-client openability. Selective removal, full compaction, and
whole-Drop deletion must remain distinct typed operations.

See
[`security-review/FUBIX-v10.1-PURGE-REMEDIATION-DISPOSITION.md`](security-review/FUBIX-v10.1-PURGE-REMEDIATION-DISPOSITION.md)
for the authenticated bundle intake, finding matrix, evidence boundary, and
residual risks.
