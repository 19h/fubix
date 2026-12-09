//! Independent append-only Merkle consistency witness daemon (`fubix-witnessd`).
//!
//! A witness holds **only opaque 32-byte commitments** (`leaf_hash` over
//! `(manifest_generation, manifest_digest)`) in a durable `redb`-backed
//! append-only Merkle tree. It never sees Drop locators, ciphertexts, keys,
//! reader sets, or client identities, and it must be operated independently of
//! the storage service (`A-10`).

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod config;
mod index;
pub mod server;
pub mod store;
pub mod wire;

pub use config::WitnessConfig;
pub use store::{WitnessError, WitnessStore};
