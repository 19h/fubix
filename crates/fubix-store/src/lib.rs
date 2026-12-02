//! # fubix object store
//!
//! A transactional, sharded, durable store for opaque encrypted objects.
//!
//! ## What it stores, and what it refuses to know
//!
//! The store holds an opaque locator, padded ciphertext (split into semantic
//! cells for a Head), and a policy record: kind, generation, coarse timestamps,
//! expiry, immutable boundary, an attenuated authorization graph, and an optional
//! control anchor. It has no account or Shelf and receives no plaintext or keys.
//! The control anchor deliberately lets it group immutable children with their
//! current Head; selected revision digests and authority-parent shape are also
//! visible. Those disclosures are the cost of server-enforced semantic rights,
//! current revocation, and safe destructive authorization.
//!
//! ## The invariants it enforces
//!
//! | Requirement | Where |
//! |---|---|
//! | `R-LIFE-01` — the maximum expiry is immutable from creation | [`record::ObjectRecord::lifetime`] |
//! | `R-LIFE-02` — expired records cannot be mutated or resurrected | `engine` check order |
//! | `R-LIFE-03` — locator reuse is blocked through the original lifetime | [`record::Tombstone`] |
//! | `R-ERROR-01` — missing, expired, deleted, and unauthorized are one answer | [`record::Outcome::Unavailable`] |
//! | `R-STORAGE-01` — durable, atomic, repairable, crash-tested | `shard`, [`Store::check`] |
//! | §13.3 — compare-and-swap on a monotonic generation | `engine::compare_and_swap` |
//! | §16.4 — idempotent operations, indexed expiry, sharded concurrency | `engine`, `shard` |
//!
//! ## Shape
//!
//! ```text
//! Store  ── shard(locator) ─▶ Shard ── queue ─▶ writer thread ─▶ one redb txn
//!   │                           │                                 one fsync
//!   └── fetch ─────────────────▶└─ read txn on a blocking thread   many readers
//! ```
//!
//! Mutations are batched into one durable commit per shard; reads never touch the
//! writer. Replies are released only after the commit succeeds, so `Accepted`
//! means "on disk", which is what the client's crash-recovery journal depends on.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod command;
mod engine;
pub mod error;
mod node;
pub mod record;
mod shard;
mod store;

pub use command::{CasCommand, CreateCommand, PurgeCommand};
pub use engine::{CollectReport, ConsistencyReport, NONCE_RETENTION};
pub use error::{Result, StoreError};
pub use record::{Burial, ObjectRecord, Outcome, Tombstone};
pub use shard::Counters;
pub use store::{
    CompactReport, DEFAULT_CACHE_BYTES, DEFAULT_MAX_BATCH, DEFAULT_QUEUE_DEPTH, DEFAULT_SHARDS,
    FetchedObject, Stats, Store, StoreConfig, StoreUsage,
};
