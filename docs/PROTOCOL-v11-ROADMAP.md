# Protocol v11 Roadmap (Wire-Breaking Evolution)

Protocol **v10.2** (the current codebase) is frozen for interoperability across
all v10 clients, storage nodes, and witnesses. Notably, two major items
discussed in earlier reviews are **already implemented and verified in v10.2**:

- **Atomic full-history compaction (`Operation::CompactHistory = 15`)**:
  atomically replaces prior content history with one parentless snapshot,
  freezes mutation before removing prior server-inventoried content objects,
  retains authorization/transition proofs for clean-client verification, and
  survives crashes via durable exact-request journals across CLI, native client,
  and browser WASM.
- **Signed local-shard node receipts (`fubix-proto/src/node.rs`, storage schema 3)**:
  distinct per-shard Ed25519 keys sign batch authorization, committed
  dispositions, terminal receipts, and acknowledgements, closing unsigned
  internal shard-boundary transitions.

The items below require **wire-format, object-schema, or cryptographic-envelope
changes** and are intentionally deferred to a future **Protocol v11** release so
v10.2 remains stable, auditable, and cleanly bounded.

## Deferred v11 Wire-Breaking Items

### 1. Authorization-Chain Checkpointing (Beyond 4,096 Mutations)
- **v10.2 status**: Every post-genesis Head mutation appends a persisted
  `HeadAuthorization` object, and clean readers replay the full chain back to
  the capability-pinned genesis key up to the explicit `4,096`-step bound.
- **v11 direction**: Introduce controller-signed / witness-anchored
  authorization-chain checkpoints (or succinct recursive/SNARK/STARK transition
  proofs) so long-lived Drops (>4,096 edits) can compact authorization history
  without sacrificing clean-reader verification or genesis pinning.

### 2. Nonce-Bound AEAD Key Commitment (`CMT-4` / Envelope v4)
- **v10.2 status**: Envelope v3 derives `(k_enc, k_com) = HKDF(key, aad)` and
  publishes `k_com` alongside a fresh random 24-byte nonce (`UtC`-style
  key-committing AEAD). Because `k_com` depends on `(key, aad)` rather than the
  random nonce, two ciphertexts sealed with the exact same `(key, aad)` share
  the same `k_com` prefix (acceptable for unique per-object keys/AD in v10,
  which includes generation/locator/nonce bindings).
- **v11 direction**: Bind the 24-byte random nonce into `HKDF(key, nonce || aad)`
  (CMT-4) in Envelope v4 so `k_com` is unlinkably fresh even if a caller reuses
  `(key, aad)` across distinct seals.

### 3. Per-Share Salted Shamir Commitments
- **v10.2 status**: `Share` encoding v3 embeds a 256-bit keyed-domain
  commitment to the reconstructed Recovery Key plus a 128-bit split identifier
  so invalid shares are caught cleanly during reconstruction. All shares of one
  split share the same commitment bytes.
- **v11 direction**: Salt the commitment per share (`H(label || split_id || index || key)`)
  or switch to Feldman/Pedersen verifiable secret sharing so trustees comparing
  only share metadata cannot correlate shares across independent splits of the
  same Recovery Key.

### 4. Rotating Head Metadata Key Across Epochs
- **v10.2 status**: Content keys rotate cleanly forward on `fubix rotate` (with
  authenticated full-snapshot cutovers so current-state Read Links open live
  state without prior epoch keys), while Head metadata encryption uses the
  Drop's root metadata key so holders of any valid capability can inspect Head
  metadata across epochs.
- **v11 direction**: Derive epoch-scoped Head metadata subkeys coupled with
  per-Grant encrypted epoch ratchet envelopes so a revoked reader loses
  visibility into post-revocation Head metadata (generation count, expiry
  extensions, new grant count) as well as content.

### 5. Chunked Large Attachments (> 4 MiB)
- **v10.2 status**: Fixed maximum padded object size of `4 MiB` (`R-SIZE-01`),
  keeping single-object padding classes simple, bounded in memory, and uniform
  across native and browser WASM clients.
- **v11 direction**: Introduce an authenticated Merkle-chunked attachment object
  kind with uniform chunk padding classes (e.g., 256 KiB / 1 MiB chunks) and
  streaming AEAD decryption so Drops can carry large binary archives without
  exceeding single-request memory or padding ceilings.

### 6. Privacy-Preserving Paid / Rate-Limited Admission
- **v10.2 status**: Size-weighted, object-bound, one-use BLAKE3 proof-of-work
  admission plus global storage and egress caps.
- **v11 direction**: Support optional Privacy Pass (RFC 9576 / VOPRF blind
  tokens) alongside BLAKE3 PoW for deployments that want equitable abuse
  resistance for low-power mobile/Tor clients without introducing user accounts
  or IP tracking.
