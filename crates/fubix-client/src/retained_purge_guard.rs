//! Protocol-v10.1 retained-Drop purge safety gate.
//!
//! A retained-Drop purge currently selects a snapshot before its destructive
//! intent and server freeze are one crash-atomic transaction. New operations
//! therefore fail closed. Whole-Drop Delete and replay of an already durable
//! destructive operation are distinct paths and remain available.

/// Stable reason returned before a new retained-Drop purge has side effects.
pub const RETAINED_DROP_PURGE_UNAVAILABLE: &str = "retained-Drop purge is unavailable until snapshot cutover and purge intent share one durable linearization point";

/// Whether this protocol revision may create a new retained-Drop purge.
///
/// The authoritative policy bit lives in `fubix-proto`, so clients and stores
/// cannot silently disagree. This helper is side-effect free and is consulted
/// before snapshot creation, journal persistence, or network I/O.
#[must_use]
pub const fn new_retained_drop_purge_allowed() -> bool {
    fubix_proto::wire::NEW_RETAINED_DROP_PURGE_ALLOWED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_retained_drop_purge_fails_closed() {
        assert!(!new_retained_drop_purge_allowed());
        assert!(RETAINED_DROP_PURGE_UNAVAILABLE.contains("linearization point"));
    }
}
