//! Client errors.
//!
//! The error type distinguishes what a user can act on from what they cannot.
//! `Unavailable` is deliberately coarse — the service will not say whether an
//! object is missing, expired, deleted, or beyond the caller's authority, and the
//! client must not invent a distinction the protocol refuses to make.

use fubix_proto::capability::CapabilityError;
use fubix_proto::objects::{DocumentError, GrantError, ObjectError, RevisionError};
use fubix_proto::wire::RejectionCode;

use crate::transport::TransportError;

/// Something went wrong.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The service could not be reached, or answered unintelligibly.
    #[error(transparent)]
    Transport(#[from] TransportError),

    /// The object is missing, expired, deleted, or beyond this capability.
    ///
    /// The service does not distinguish these, so neither does this error. §16.3
    /// makes that indistinguishability a requirement, and a client that guessed
    /// would be inventing an oracle the protocol went to some trouble to remove.
    #[error(
        "that Drop is not available: it may never have existed, may have expired, may have been deleted, or may be outside this capability"
    )]
    Unavailable,

    /// Another writer changed the Drop first.
    #[error("another editor changed this Drop; reload and try again")]
    Conflict,

    /// The service refused the request for a stated reason.
    #[error("the service refused the request: {0}")]
    Refused(RejectionCode),

    /// This capability does not permit the requested operation.
    #[error("this link does not carry the authority for that")]
    Unauthorized,

    /// Decryption or authentication failed.
    ///
    /// Reached when a key does not match, or when the service returned something
    /// other than what was asked for. Both are treated as hostile, not as a
    /// recoverable state (§6.2.19).
    #[error("the returned object did not authenticate; it was not what was asked for")]
    Tampered,

    /// An authenticated history reference could not be resolved.
    ///
    /// This is distinct from an unavailable Drop: the Head authenticated, but a
    /// revision or visibility object it commits to was omitted. Treating that as
    /// ordinary absence would let a service present a plausible partial history.
    #[error("the Drop's authenticated history is incomplete or was selectively withheld")]
    IncompleteHistory,

    /// A catalog recovery scan had indeterminate probes.
    #[error("Shelf recovery is incomplete: {failed} catalog probes failed or were malformed")]
    IncompleteRecovery {
        /// Number of candidates whose state could not be established.
        failed: usize,
    },

    /// A revision or Grant failed verification.
    #[error("verification failed: {0}")]
    Verification(String),

    /// The content violates a structural limit.
    #[error(transparent)]
    Document(#[from] DocumentError),

    /// The capability could not be parsed.
    #[error(transparent)]
    Capability(CapabilityError),

    /// Local state could not be read or written.
    #[error("local state: {0}")]
    LocalState(String),

    /// Local state is present but does not decrypt.
    ///
    /// §6.2.19: this must fail closed. The invalid ciphertext is retained, writes
    /// are blocked, and the user is asked to export it or to start a new Shelf
    /// explicitly — never silently replaced with an empty one.
    #[error("the local Shelf is present but does not decrypt; it has been left untouched")]
    ShelfCorrupt,

    /// The operating-system entropy source was unavailable.
    #[error("the operating-system entropy source is unavailable")]
    Random,

    /// A proof-of-work challenge could not be solved within the configured budget.
    #[error("the service asked for more work than this client is configured to do")]
    AdmissionTooExpensive,
}

impl From<CapabilityError> for ClientError {
    fn from(error: CapabilityError) -> Self {
        match error {
            // A capability that does not carry the authority for an operation is
            // an authorization answer, not a parsing one; conflating them would
            // report "malformed link" for an ordinary read-only link.
            CapabilityError::InsufficientAuthority => Self::Unauthorized,
            other => Self::Capability(other),
        }
    }
}

impl From<ObjectError> for ClientError {
    fn from(error: ObjectError) -> Self {
        match error {
            ObjectError::Aead(_) | ObjectError::WrongKind { .. } => Self::Tampered,
            other => Self::Verification(other.to_string()),
        }
    }
}

impl From<RevisionError> for ClientError {
    fn from(error: RevisionError) -> Self {
        Self::Verification(error.to_string())
    }
}

impl From<GrantError> for ClientError {
    fn from(error: GrantError) -> Self {
        Self::Verification(error.to_string())
    }
}

impl From<fubix_proto::crypto::RandomError> for ClientError {
    fn from(_: fubix_proto::crypto::RandomError) -> Self {
        Self::Random
    }
}

impl From<fubix_proto::padding::PaddingError> for ClientError {
    fn from(error: fubix_proto::padding::PaddingError) -> Self {
        Self::Verification(error.to_string())
    }
}

impl ClientError {
    /// Whether retrying the same operation could succeed.
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Conflict
                | Self::Transport(TransportError::Unreachable(_))
                | Self::Refused(RejectionCode::RateLimited)
        )
    }
}

/// Result alias for client operations.
pub type Result<T> = core::result::Result<T, ClientError>;
