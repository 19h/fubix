//! Storage errors.

use std::path::PathBuf;

/// The store could not complete an operation.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The underlying database reported an error.
    #[error("storage engine error: {0}")]
    Engine(String),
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
}

/// Result alias for store operations.
pub type Result<T> = core::result::Result<T, StoreError>;

macro_rules! from_engine_error {
    ($($ty:path),* $(,)?) => {
        $(
            impl From<$ty> for StoreError {
                fn from(error: $ty) -> Self {
                    Self::engine(error)
                }
            }
        )*
    };
}

from_engine_error!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    redb::SetDurabilityError,
);
