//! Storage errors.

use std::io::ErrorKind;
use std::path::PathBuf;

/// The store could not complete an operation.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The underlying database reported an error.
    #[error("storage engine error: {0}")]
    Engine(String),
    /// Configured capacity or filesystem free-space waterline was reached.
    ///
    /// Surfaced distinctly from generic engine faults so admission can refuse
    /// new writes while deletion and collection continue uninterrupted.
    #[error("storage capacity or free-space waterline reached")]
    StorageFull,
    /// A stored record could not be decoded.
    ///
    /// This is corruption, not hostile input: everything in the database was
    /// written by this process. It is surfaced rather than skipped, because
    /// silently ignoring an undecodable record turns a detectable fault into a
    /// silent data loss.
    #[error("stored record is corrupt at {context}")]
    Corrupt {
        /// Which structure failed to decode.
        context: &'static str,
    },
    /// The store directory could not be prepared.
    #[error("cannot open store at {}: {source}", path.display())]
    Open {
        /// The path that failed.
        path: PathBuf,
        /// The underlying cause.
        #[source]
        source: std::io::Error,
    },
    /// A write could not be queued or its result could not be awaited.
    ///
    /// Reached only when a shard writer has stopped, which means the process is
    /// shutting down or a writer thread panicked.
    #[error("storage writer is unavailable")]
    WriterUnavailable,
    /// The configuration is not usable.
    #[error("invalid store configuration: {0}")]
    Config(&'static str),
}

impl StoreError {
    pub(crate) fn engine(error: impl core::fmt::Display) -> Self {
        Self::Engine(error.to_string())
    }

    pub(crate) fn from_io(error: &std::io::Error) -> Self {
        if is_storage_full(error) {
            Self::StorageFull
        } else {
            Self::engine(error)
        }
    }

    /// Clones a descriptive error preserving typed capacity/corrupt variants.
    pub(crate) fn clone_for_batch(&self) -> Self {
        match self {
            Self::StorageFull => Self::StorageFull,
            Self::Corrupt { context } => Self::Corrupt { context },
            Self::WriterUnavailable => Self::WriterUnavailable,
            Self::Config(msg) => Self::Config(msg),
            Self::Engine(msg) => Self::Engine(msg.clone()),
            Self::Open { path, source } => Self::Engine(format!("{}: {source}", path.display())),
        }
    }
}

fn is_storage_full(error: &std::io::Error) -> bool {
    if error.kind() == ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = error.raw_os_error()
        && (code == libc::ENOSPC || code == libc::EDQUOT)
    {
        return true;
    }
    false
}

/// Result alias for store operations.
pub type Result<T> = core::result::Result<T, StoreError>;

impl From<redb::StorageError> for StoreError {
    fn from(error: redb::StorageError) -> Self {
        match &error {
            redb::StorageError::Io(io) => Self::from_io(io),
            _ => Self::engine(error),
        }
    }
}

impl From<redb::CommitError> for StoreError {
    fn from(error: redb::CommitError) -> Self {
        match error {
            redb::CommitError::Storage(storage) => Self::from(storage),
            other => Self::engine(other),
        }
    }
}

impl From<redb::DatabaseError> for StoreError {
    fn from(error: redb::DatabaseError) -> Self {
        match error {
            redb::DatabaseError::Storage(storage) => Self::from(storage),
            other => Self::engine(other),
        }
    }
}

impl From<redb::TransactionError> for StoreError {
    fn from(error: redb::TransactionError) -> Self {
        match error {
            redb::TransactionError::Storage(storage) => Self::from(storage),
            other => Self::engine(other),
        }
    }
}

impl From<redb::TableError> for StoreError {
    fn from(error: redb::TableError) -> Self {
        match error {
            redb::TableError::Storage(storage) => Self::from(storage),
            other => Self::engine(other),
        }
    }
}

impl From<redb::CompactionError> for StoreError {
    fn from(error: redb::CompactionError) -> Self {
        match error {
            redb::CompactionError::Storage(storage) => Self::from(storage),
            other => Self::engine(other),
        }
    }
}

impl From<redb::Error> for StoreError {
    fn from(error: redb::Error) -> Self {
        match error {
            redb::Error::Io(io) => Self::from_io(&io),
            other => Self::engine(other),
        }
    }
}

impl From<redb::SetDurabilityError> for StoreError {
    fn from(error: redb::SetDurabilityError) -> Self {
        Self::engine(error)
    }
}
