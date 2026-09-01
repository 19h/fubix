//! Cryptographic primitives, wrapped so that protocol code cannot misuse them.
//!
//! Every primitive here is exposed through a narrow, domain-separated interface.
//! Raw keys are never `Copy`, never `Debug`-printed, and are zeroized on drop;
//! every derivation carries an explicit, versioned label; every AEAD operation is
//! key-committing and binds a structured associated-data header.
//!
//! The algorithm choices, and the labels used to derive from them, follow
//! §8 and §13.1 of the consolidated architecture. Algorithm agility is expressed
//! through [`crate::suite::Suite`] rather than through feature flags, so that the
//! selected suite is an authenticated part of every object.

pub mod aead;
pub mod hash;
pub mod hpke;
pub mod kdf;
pub mod pow;
pub mod random;
pub mod secret;
pub mod sign;

pub use aead::{AeadError, COMMITMENT_LEN, NONCE_LEN, TAG_LEN, open, seal};
pub use hash::{Digest, Hasher, sha256, tagged};
pub use kdf::{Prk, derive, expand, extract, hmac_sha256};
pub use random::{RandomError, random_array, random_bytes};
pub use secret::{Secret, SymmetricKey};
pub use sign::{Signature, SigningKey, VerifyingKey};
