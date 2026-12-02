//! # fubix client
//!
//! The client half of the fubix protocol: everything that holds a key.
//!
//! ## Layers
//!
//! ```text
//! transport   how bytes reach the service, and what that says about your address
//! session     five protocol calls; locators, sealed objects, signed requests
//! drop        revisions, the DAG, visibility, merges, rotation, purge
//! grants      invitation, offer, countersigned acceptance
//! shelf       the collection of Drops, and how it is recovered
//! local       encrypted device state and the transaction journal
//! status      what the interface must say about all of the above
//! ```
//!
//! Only [`transport`] performs I/O with a socket; everything above it is written
//! against the [`transport::Transport`] trait, so the whole protocol runs in
//! process in a test.
//!
//! ## What this client is careful about
//!
//! * **It never invents a distinction the protocol refuses to make.** Missing,
//!   expired, deleted, and unauthorized arrive as one answer, and
//!   [`error::ClientError::Unavailable`] says all four.
//! * **It fails closed.** Local state that does not decrypt poisons the store
//!   rather than being replaced with an empty one (§6.2.19), and an object that
//!   does not authenticate is [`error::ClientError::Tampered`], not a warning.
//! * **It never silently loses an edit.** Concurrent writes become branches; a
//!   merge preserves every version; a stale write is reported (§6.2.5).
//! * **It says what it cannot do.** [`status::SecurityState`] reports seven
//!   independent properties and one non-dismissible statement, because §18.1 is
//!   right that none of them implies another.
//!
//! ## What it cannot do
//!
//! It cannot make a hostile application origin safe (§5.1.3). It cannot detect a
//! service that withholds the newest Head from a device that has never seen this
//! Drop before (§5.2.3) — for that it needs a local checkpoint, which the Shelf
//! keeps, or an independent witness. It cannot retract plaintext a reader already
//! holds (§15.6). Each of these is stated at the API that would otherwise seem to
//! promise it.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod drop;
pub mod error;
pub mod grants;
pub mod join;
pub mod mutation;
pub mod retained_purge_guard;
// Durable local state needs a filesystem, which the web does not have.
#[cfg(not(target_family = "wasm"))]
pub mod local;
pub mod session;
pub mod shelf;
pub mod status;
pub mod transport;

pub use drop::{
    AuthenticatedObservation, DeletionDrop, Drop, DropOptions, RepairAnchors, RepairDrop,
    RevisionView,
};
pub use error::{ClientError, Result};
pub use grants::{Delegate, OfferTerms};
#[cfg(not(target_family = "wasm"))]
pub use local::{FileMutationJournal, JournalEntry, LocalStore, Phase, ReadOnlyLocalStore};
pub use mutation::{
    DestructivePhase, MutationJournal, MutationPhase, PendingDestructiveOperation, PendingMutation,
};
pub use session::{Accepted, Clock, PreparedCas, PreparedDestructive, Session};
pub use shelf::{Shelf, ShelfProfile};
pub use status::{ClientIntegrity, SecurityState, StatusRow, WitnessState};
#[cfg(not(target_family = "wasm"))]
pub use transport::{HttpConfig, HttpTransport};
pub use transport::{NetworkProfile, Transport, TransportError};
