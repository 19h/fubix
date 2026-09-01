//! Shared server state.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fubix_proto::time::Timestamp;
use fubix_store::Store;

use crate::admission::AdmissionPolicy;
use crate::config::Config;

/// Where the server's notion of "now" comes from.
///
/// Injectable so that lifetime and expiry behaviour can be tested across months
/// without waiting for them, and so that a test's assertions about coarsening are
/// exact rather than approximate.
#[derive(Debug, Clone)]
pub enum Clock {
    /// The system clock.
    System,
    /// A fixed instant, for tests.
    Fixed(Timestamp),
}

impl Clock {
    /// The current time, in whole seconds since the Unix epoch.
    pub fn now(&self) -> Timestamp {
        match self {
            Self::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(Timestamp::EPOCH, |elapsed| {
                    Timestamp::from_secs(elapsed.as_secs())
                }),
            Self::Fixed(instant) => *instant,
        }
    }
}

/// State shared by every handler.
#[derive(Debug, Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    store: Arc<Store>,
    admission: AdmissionPolicy,
    config: Config,
    clock: Clock,
}

impl AppState {
    /// Assembles the shared state.
    pub fn new(
        store: Arc<Store>,
        admission: AdmissionPolicy,
        config: Config,
        clock: Clock,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                admission,
                config,
                clock,
            }),
        }
    }

    /// The object store.
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// A cloneable handle to the object store.
    pub fn store_handle(&self) -> Arc<Store> {
        Arc::clone(&self.inner.store)
    }

    /// The admission policy.
    pub fn admission(&self) -> &AdmissionPolicy {
        &self.inner.admission
    }

    /// The server configuration.
    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    /// The current time.
    pub fn now(&self) -> Timestamp {
        self.inner.clock.now()
    }
}
