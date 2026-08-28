# Protocol v5 implementation map

This document describes the source currently in this workspace. The earlier
architecture and audits are historical input; the disposition of every v4
finding is recorded in
[`FUBIX-v5-SECURITY-DISPOSITION.md`](FUBIX-v5-SECURITY-DISPOSITION.md).

## Load-bearing invariants

| Invariant | Enforcement | Regression evidence |
|---|---|---|
| Every encryption uses a fresh nonce | Versioned AEAD envelope serializes a random XChaCha nonce and key commitment | `every_seal_uses_a_fresh_nonce`, `repeated_mutable_state_seals_never_reuse_a_nonce`, legacy-envelope rejection |
| Semantic rights cannot be relabelled or spliced | A signed canonical `HeadManifest` binds scope, exact predecessor and all typed cells; every cell has a manifest AEAD binding; the store permits only generation plus the operation's one semantic cell to change | `historical_head_cells_cannot_be_spliced_into_a_new_generation`, `head_manifests_are_scope_change_and_binding_sensitive`, operation/rights regressions |
| Delegation cannot amplify or survive parent revocation | The clear authority graph binds Grant commitments, parents, rights, windows, and remaining depth; every authorization walks live ancestors | `delegation_cannot_amplify_the_signers_server_enforced_authority`, `revoking_a_parent_disables_its_nested_authority_subtree` |
| Replacement authority sets are signed | `RequestContext.authority_set_hash`; client reconciles clear authority records with authenticated Grant state | `replacement_authorities_cannot_be_substituted_after_signing`, signed-request round trips |
| Immutable children do not self-authorize or retain stale ACLs | `ChildContext` binds the exact live Head manifest/generation and Grant; creation linearizes on the Head shard with an empty child ACL; every fetch uses the Head expiry group | `anchored_children_cannot_self_register_or_use_stale_head_authority`, `shortening_head_expiry_atomically_gates_existing_children` |
| A purge cannot smuggle foreign locators | Every target must be live or tombstoned under the signed anchor; durable batches commit to the sorted complete target set | `purge_removes_only_authorized_targets_across_shards`, `purge_manifests_span_more_than_256_history_objects` |
| Conflicting edits preserve both originals | The losing immutable revision hash is retained and retried in a union Head transition | `concurrent_editors_branch_and_merge_without_loss` |
| History cannot be selectively omitted | Every authenticated revision/event link must resolve and every attestation must verify | end-to-end history, visibility, and attestation tests |
| Rollback checks precede history acceptance | CLI and browser pass the saved `Checkpoint` into `Drop::open_checked` | `a_rollback_is_detected_only_against_a_local_checkpoint` |
| Read links do not gain future keys | `ContentAccess::Scoped` contains an explicit epoch map | `scoped_capabilities_cannot_read_epochs_they_were_not_given` |
| Rotation is a bounded authenticated cutover | One full snapshot merges every tip, carries revision/visibility floors and exact predecessor context, and current-state links retain one epoch key | `rotation_cutovers_bind_the_exact_predecessor_and_snapshot`, `current_state_links_work_after_more_than_sixty_four_rotations`, `concurrent_editors_branch_and_merge_without_loss` |
| Visibility authority is exact | Each event and child context bind scope, epoch, Head manifest/generation, Grant commitment and Persona; opening requires live `HIDE` authority | `a_valid_visibility_signature_is_not_grant_authority`, `rotation_moves_the_content_epoch_forward` |
| Nonce replay is exact-command idempotency | Typed phase outcome plus shard-local claim binds the full canonical command; purge side effects consume only reloaded durable records | `idempotency_commitments_cover_every_command_and_request_field`, `nonce_reuse_cannot_cross_objects_shards_or_tenants`, `accepted_purge_nonce_cannot_be_replayed_as_another_tenants_delete` |
| Populated legacy state is never reinterpreted | Protocol, domain, endpoint, link, envelope, and table namespaces are v5; a schema marker gates store opening | `populated_unmarked_stores_are_not_reinterpreted_as_v5`, `a_non_v5_schema_marker_is_rejected` |
| Recovery is complete or explicitly indeterminate | `RecoveryReport` retains failed probes; `into_complete` fails if any remain | recovery scan and failure-classification tests |
| Repair cannot reopen old locators | Missing-payload metadata is converted to a boundary-preserving tombstone | `repair_buries_metadata_whose_payload_is_missing` |
| Acknowledged writes are durable | One writer per shard; replies release only after transaction commit | `a_killed_process_loses_nothing_it_reported_durable` |

## Protocol shape

- `PROTOCOL_VERSION` is 5 and all active endpoints, link fragments, labels, local
  state AADs, and capability checks use v5 domains.
- Pre-v5 ciphertext and capability links are rejected; no silent reinterpretation
  or in-place migration is attempted.
- A Head is a signed canonical aggregate over independently padded, compressed,
  authenticated cells. Every transition replaces the encrypted generation cell
  and exactly one operation-specific cell; all other ciphertext bytes remain
  identical. The store verifies both signatures and exact commitments.
- The current selected revision digests are clear opaque commitments so the store
  can distinguish a one-tip edit, a conflict-preserving union, and a merge. Their
  corresponding locators remain derived from the secret locator key, but this
  shape and change pattern are server-visible metadata.
- Revisions and visibility events are immutable. Their clear store record contains
  an anchor, not the Drop's full ACL. This deliberately reveals within-Drop
  membership to the service.
- Grant installation supports parent-bound, depth-limited nested Drop delegation.
  The server independently enforces attenuation and disables a complete subtree
  when an ancestor is revoked. Unsupported Shelf snapshot/steward target variants
  were removed.
- Purge/delete uses signed operation IDs, target-set commitments, bounded durable
  chunks, final completion verification, and expiry of abandoned progress.

## Client and deployment truth

- Browser local storage contains only the sealed Shelf; the legacy v2 plaintext
  Recovery Key entry is deleted if found.
- The CLI wraps a Recovery Key by default and labels plaintext storage unsafe.
- Native builds report `NativeUnverified` until an offline manifest signature and
  every asset have been checked. Deterministic staging, signature/downgrade
  verification, and independent-runner comparison are implemented.
- Witness inclusion, consistency, exact-manifest anchoring, multi-pin quorum,
  cross-signed rotation, and gossip comparison are implemented. No independent
  witness operator or out-of-band pin distribution ships here.
- Direct HTTP(S) reveals source and timing. SOCKS support is transport plumbing,
  not evidence that an onion/OHTTP deployment exists.
- Fixed-verification-cost BLAKE3 proof of work is the only implemented admission
  mode. Attacker-selected network Argon2 costs and blind/prepaid token stubs do
  not exist. `cargo run -p fubix-proto --example admission-benchmark --release`
  measures the actual CPU solve and one-hash verification paths; browser, phone,
  GPU, and server-fleet results must be gathered on those real targets.
- `deny.toml` enforces advisory, license, registry, wildcard, and forbidden
  OpenSSL policy. The SHA-pinned CI workflow emits per-artifact CycloneDX JSON
  and uses short-lived GitHub/Sigstore identity to attest native client, server,
  and browser-engine artifacts on push builds. A local run cannot stand in for
  that hosted identity.
- The executable v5 model is output-compared in CI; the checksum-pinned bounded
  TLC configuration has a committed local result. The ProVerif input is present
  but has not been executed in this workspace.

## Operational requirements not discharged by unit tests

Before a public or sensitive deployment, independently verify artifact
provenance, dependencies, TLS termination, provider flow logs, reverse-proxy
logs, crash telemetry, backups, retention, filesystem metadata, admission cost,
abuse response, and witness/operator separation. The server configuration does
not contain posture booleans that could turn those external facts into unchecked
product claims.
