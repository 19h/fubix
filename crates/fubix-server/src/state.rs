//! Shared server state.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fubix_proto::time::Timestamp;
use fubix_store::Store;
use tokio::sync::Semaphore;

use crate::admission::{AdmissionPolicy, EgressBudget};
use crate::config::Config;
use crate::ops::ServerMetrics;

/// Where the server's notion of "now" comes from.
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
    egress: EgressBudget,
    metrics: Arc<ServerMetrics>,
    work_permits: Arc<Semaphore>,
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
        let egress = EgressBudget::new(
            config.admission.max_egress_bytes_per_sec,
            config.admission.egress_burst_bytes,
        );
        let work_permits = Arc::new(Semaphore::new(config.limits.max_concurrent_requests.max(1)));
        Self {
            inner: Arc::new(Inner {
                store,
                admission,
                egress,
                metrics: Arc::new(ServerMetrics::default()),
                work_permits,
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

    /// The global egress budget.
    pub fn egress(&self) -> &EgressBudget {
        &self.inner.egress
    }

    /// Aggregate server metrics.
    pub fn metrics(&self) -> &ServerMetrics {
        &self.inner.metrics
    }

    /// A cloneable handle to the aggregate server metrics.
    pub fn metrics_handle(&self) -> Arc<ServerMetrics> {
        Arc::clone(&self.inner.metrics)
    }

    /// Concurrency permits bounding active crypto/storage work independently
    /// of uniform failure-latency sleep padding.
    pub fn work_permits(&self) -> &Arc<Semaphore> {
        &self.inner.work_permits
    }

    /// The server configuration.
    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    /// A clone of the configured clock.
    pub fn clock(&self) -> Clock {
        self.inner.clock.clone()
    }

    /// The current time.
    pub fn now(&self) -> Timestamp {
        self.inner.clock.now()
    }
}
