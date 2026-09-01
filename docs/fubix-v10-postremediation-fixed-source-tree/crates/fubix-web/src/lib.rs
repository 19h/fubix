//! # fubix browser engine
//!
//! The whole fubix protocol, compiled to WebAssembly, driven by a host that only
//! moves bytes.
//!
//! ## Why this shape
//!
//! A browser client is the *weakest* client profile this architecture defines:
//! §5.1.3 and `R-CLIENT-01` are explicit that it trusts the origin serving it on
//! every load, and that no header, pinning scheme, or service worker changes
//! that. Given that, the remaining question is what a browser client should be
//! careful about, and the answer is: everything else.
//!
//! So the split here is not "some logic in Rust, some in JavaScript". It is:
//!
//! ```text
//! WebAssembly   key derivation, encryption, signing, canonical encoding,
//!               capability parsing, the revision DAG, visibility replay,
//!               the Shelf, catalog sharding, admission puzzles, every
//!               invariant check, and every honest statement about them
//!
//! JavaScript    fetch(), the DOM, and nothing else
//! ```
//!
//! The host holds no key, parses no protocol object, and makes no decision. It
//! can be reviewed as a renderer. There is exactly one implementation of the
//! protocol in this workspace, and the browser runs it.
//!
//! ## How an async protocol runs with no runtime
//!
//! [`driver`] is a complete executor for these operations in about forty lines:
//! poll with a no-op waker, and interpret `Pending` as "the transport recorded a
//! request". That works because [`fubix_proto`] is sans-I/O and
//! [`fubix_client`]'s operations await nothing but their transport — the same
//! property that lets the native client run them on tokio.
//!
//! ## Layout
//!
//! | Module | Responsibility |
//! |---|---|
//! | [`abi`] | The WebAssembly boundary. The only `unsafe` in the workspace. |
//! | [`driver`] | The step executor and the host-driven transport. |
//! | [`engine`] | Protocol state, operations, and their rendering. |
//! | [`json`] | A writer for the boundary. There is no parser. |
//! | `random` | The single host import: a cryptographic random source. |

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod abi;
pub mod driver;
pub mod engine;
pub mod json;
pub mod random;

pub use driver::{HostRequest, Operation, Step, StepTransport};
pub use engine::{DropSnapshot, Engine, OpOutput};
