//! Protocol-v10.1 retained-Drop purge safety gate.
//!
//! Legacy selective revision removal has no agreed visible/physical semantics.
//! It remains unavailable. Atomic full-history compaction, whole-Drop Delete,
//! and replay of already durable commands use their distinct protocol types.

/// Stable reason returned before legacy selective Purge has any side effects.
pub const RETAINED_DROP_PURGE_UNAVAILABLE: &str = "selective retained-Drop purge is unavailable; use atomic history compaction for full-history removal";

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
        assert!(RETAINED_DROP_PURGE_UNAVAILABLE.contains("selective"));
    }
}
