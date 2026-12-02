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

    /// The key file or its containing directory has unsafe permissions.
    #[error("unsafe permissions on key file or directory: {0}")]
    KeyFilePermissions(String),

    /// A symbolic link was encountered where a private regular file or directory was required.
    #[error("refusing to follow symbolic link at {0}")]
    KeyFileSymlink(String),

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

impl CliError {
    /// Distinct semantic exit code for scripts and automation:
    /// - `2`: usage, argument, confirmation, keyfile, or passphrase error
    /// - `3`: Drop unavailable, unauthorized, or request refused
    /// - `4`: concurrent write conflict (retryable)
    /// - `5`: cryptographic verification, tampering, incomplete history, or corrupt Shelf
    /// - `6`: network/transport error or admission budget exceeded
    /// - `1`: local I/O or internal error
    pub(crate) fn exit_code(&self) -> std::process::ExitCode {
        let code: u8 = match self {
            Self::Usage(_)
            | Self::NotConfirmed(_)
            | Self::Capability(_)
            | Self::Recovery(_)
            | Self::Document(_)
            | Self::KeyFileMalformed
            | Self::KeyFilePermissions(_)
            | Self::KeyFileSymlink(_)
            | Self::Passphrase
            | Self::NoRecoveryKey => 2,
            Self::Client(client) => match client {
                ClientError::Unavailable | ClientError::Unauthorized | ClientError::Refused(_) => 3,
                ClientError::Conflict => 4,
                ClientError::Tampered
                | ClientError::IncompleteHistory
                | ClientError::Verification(_)
                | ClientError::ShelfCorrupt => 5,
                ClientError::Transport(_)
                | ClientError::AdmissionTooExpensive
                | ClientError::IncompleteRecovery { .. } => 6,
                ClientError::Document(_) | ClientError::Capability(_) => 2,
                ClientError::LocalState(_) | ClientError::Random => 1,
            },
            Self::Io(_) | Self::Random => 1,
        };
        std::process::ExitCode::from(code)
    }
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
