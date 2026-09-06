//! # fubix protocol core
//!
//! A sans-I/O implementation of the fubix capability-addressed encrypted Drop
//! protocol, version 2, as specified in
//! `docs/colleague-review-integrated-architecture-v2.md`.
//!
//! ## Scope
//!
//! This crate contains **no I/O, no async, and no clock**. Every operation is a
//! pure function of its arguments: bytes and time enter through parameters and
//! leave through return values. That is not stylistic — it is what makes the
//! protocol testable against golden vectors, portable to a browser or a native
//! client without change, and reviewable without tracing a runtime.
//!
//! ## What the protocol guarantees, and what it does not
//!
//! The architecture is explicit that confidentiality, at-rest unlinkability,
//! live unlinkability, source-address privacy, access-pattern privacy, rollback
//! consistency, and transcript deniability are **seven separate properties, none
//! of which implies another** (§18.1). This crate implements mechanisms for the
//! first, second, sixth and seventh; the remaining three are deployment
//! properties that no amount of client-side cryptography can supply, and the API
//! is shaped so that a caller cannot accidentally claim them.
//!
//! ## Module map
//!
//! | Module | Responsibility | Specification |
//! |---|---|---|
//! | [`codec`] | Deterministic canonical encoding, strict on decode | `R-CRYPTO-01` |
//! | [`crypto`] | Primitives, each behind a misuse-resistant interface | §8 |
//! | [`labels`] | Every domain-separation string | §8, §12, §13.1 |
//! | [`suite`] | Authenticated version and algorithm-suite identifiers | `R-CRYPTO-02/03` |
//! | [`time`] | Immutable lifetime boundaries and coarse buckets | §17, `R-LIFE-01` |
//! | [`ids`] | Non-interchangeable opaque identifiers | §16 |
//! | [`rights`] | The Grant rights bitmap | §15.4 |
//! | [`keys`] | The Recovery-Key hierarchy and per-Drop derivation | §8, §12 |
//! | [`recovery`] | Recovery-Key encoding, checksums, and passphrase wrapping | §8.1 |
//! | [`sigil`] | Deterministic local identicons and aliases | §12 |
//! | [`capability`] | Read / Edit / Control capabilities and link handling | §10 |
//! | [`padding`] | Length-class padding for stored objects and network frames | §20 |
//! | [`objects`] | Revisions, Heads, visibility events, Grants, catalog slots | §13, §15 |
//! | [`wire`] | Request contexts, signed mutations, uniform responses | §16 |
//! | [`witness`] | Append-only Merkle consistency witness | §13.3, RFC 9162 |
//!
//! ## Honesty
//!
//! The protocol does not claim absolute anonymity, guaranteed recipient-side
//! deletion, universal non-attribution, or warrant immunity (§26.20). Where an
//! API's guarantee has a boundary, the boundary is documented on the API, not in
//! marketing copy.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod capability;
pub mod codec;
pub mod compress;
pub mod crypto;
pub mod ids;
pub mod keys;
pub mod labels;
pub mod node;
pub mod objects;
pub mod padding;
pub mod recovery;
pub mod rights;
pub mod sigil;
pub mod suite;
pub mod time;

pub mod wire;
pub mod witness;

pub use capability::{Capability, CapabilityError, ContentAccess, Tier};
pub use codec::{Decode, Encode};
pub use crypto::{Digest, Secret, Signature, SigningKey, SymmetricKey, VerifyingKey};
pub use ids::{
    DropScope, EventId, GrantId, InvitationId, Locator, OperationId, ROOT_GRANT_ID, RequestNonce,
    RevisionId,
};
pub use keys::{DropRoot, DropSecrets, PersonaKeys, RecoveryKey, RootKeys};
pub use objects::{
    AttributionMode, Document, DocumentFile, Grant, HeadState, MediaKind, ObjectKind, Revision,
    SealedObject, VisibilityEvent,
};
pub use padding::Profile as PaddingProfile;
pub use rights::Rights;
pub use sigil::Sigil;
pub use suite::{PROTOCOL_VERSION, Suite, Version};
pub use time::{Duration, Lifetime, MAX_LIFETIME, MAX_LIFETIME_SECS, Timestamp};
