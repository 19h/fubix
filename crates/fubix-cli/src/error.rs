//! Command-line errors, phrased for a person rather than for a log.

use fubix_client::ClientError;
use fubix_proto::capability::CapabilityError;
use fubix_proto::recovery::RecoveryError;

/// Something the command could not do.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CliError {
    /// The protocol client reported a failure.
    #[error(transparent)]
    Client(#[from] ClientError),

    /// A link could not be read.
    #[error("that is not a fubix link: {0}")]
    Capability(#[from] CapabilityError),

    /// A Recovery Key could not be read.
    #[error(transparent)]
    Recovery(#[from] RecoveryError),

    /// The content violates a structural limit.
    #[error(transparent)]
    Document(#[from] fubix_proto::objects::DocumentError),

    /// A file could not be read or written.
    #[error("{0}")]
    Io(#[from] std::io::Error),

    /// The key file is not in a format this build understands.
    #[error("the key file is not readable; it may be from a different version")]
    KeyFileMalformed,

    /// The passphrase did not unwrap the key file.
    #[error("that passphrase does not unwrap this key file")]
    Passphrase,

    /// No Recovery Key was supplied and none is stored.
    #[error(
        "no Recovery Key: pass --recovery-key, set FUBIX_RECOVERY_KEY, or run `fubix init` first"
    )]
    NoRecoveryKey,

    /// The operation needs a confirmation the user did not give.
    #[error("{0}")]
    NotConfirmed(&'static str),

    /// The arguments do not describe a possible operation.
    #[error("{0}")]
    Usage(String),

    /// The operating-system entropy source was unavailable.
    #[error("the operating-system entropy source is unavailable")]
    Random,
}

impl From<fubix_proto::crypto::RandomError> for CliError {
    fn from(_: fubix_proto::crypto::RandomError) -> Self {
        Self::Random
    }
}

impl From<fubix_client::TransportError> for CliError {
    fn from(error: fubix_client::TransportError) -> Self {
        Self::Client(ClientError::Transport(error))
    }
}

/// Result alias for command handlers.
pub(crate) type Result<T> = core::result::Result<T, CliError>;
