//! # fubix Drop service
//!
//! The server half of the fubix protocol: five generic endpoints over an opaque
//! object store, with anonymous admission control and deliberately uniform
//! failures.
//!
//! ## What this service can and cannot see
//!
//! It sees opaque 32-byte locators, padded content ciphertext, current selected
//! revision digests, the public semantic transition graph, complete public Grant
//! evidence (including signed Invitations, policy, and optional Audit Personas),
//! coarse timestamps, padded request sizes, and the control anchor binding every
//! immutable child to its Head. These fields deliberately reveal within-Drop
//! membership and publisher/delegation metadata so revocation, transition
//! integrity, quotas, and deletion can be enforced. It does not receive content
//! plaintext, decryption keys, or the secret digest-to-locator mapping.
//!
//! It also *observes traffic*, and the documentation says so rather than
//! implying otherwise. §18.4: "no logs" means intended retained telemetry under
//! operator control; it does not mean the running process cannot see a request.
//! Source-address privacy is a deployment property — Tor, an onion service, or a
//! non-colluding OHTTP relay. This repository supplies none of those deployments;
//! the direct server must not be presented as providing source anonymity.
//!
//! ## The uniformity rule
//!
//! Every failure that occurs before request authorization succeeds collapses to
//! one answer, [`fubix_proto::wire::ResponseKind::Unavailable`], padded to a
//! fixed class and held to a latency floor. Missing, expired, deleted, and
//! unauthorized are therefore indistinguishable in status, content, size, and
//! coarse timing (`R-ERROR-01`). Only after a signature verifies against a
//! registered authority does a response become specific.
//!
//! ## Deliberate omissions
//!
//! * **No HTTP compression.** Objects are padded to a length class before
//!   encryption; compressing the transport would undo that and reintroduce a
//!   length oracle.
//! * **No locator in any path, query string, metric label, or span field.**
//!   §6.2.21: those are the surfaces that retain data by accident.
//! * **No per-address rate limiting at the application layer.** It would require
//!   retaining source addresses, which the onion and OHTTP deployment profiles
//!   are specifically designed not to have. Abuse is priced structurally, through
//!   [`admission`], and bounded globally through concurrency and body limits.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod admission;
pub mod api;
pub mod collector;
pub mod config;
pub mod security;
pub mod shell;
pub mod state;

use std::sync::Arc;

use axum::Router;
use tokio::sync::watch;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::timeout::TimeoutLayer;

pub use admission::{AdmissionPolicy, Verdict};
pub use config::{Config, ConfigError};
pub use state::{AppState, Clock};

/// The server could not start.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// The configuration is unusable.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The store could not be opened.
    #[error(transparent)]
    Store(#[from] fubix_store::StoreError),
    /// The listener could not be bound, or the accept loop failed.
    #[error("network error: {0}")]
    Io(#[from] std::io::Error),
    /// The operating-system entropy source was unavailable.
    #[error("the operating-system entropy source is unavailable")]
    Random,
}

impl From<fubix_proto::crypto::RandomError> for ServerError {
    fn from(_: fubix_proto::crypto::RandomError) -> Self {
        Self::Random
    }
}

/// Opens the store and assembles the shared state.
pub fn build_state(config: Config, clock: Clock) -> Result<AppState, ServerError> {
    config.validate()?;
    let store = Arc::new(fubix_store::Store::open(&config.storage.to_store_config())?);
    let admission = AdmissionPolicy::new(config.admission.clone())?;
    Ok(AppState::new(store, admission, config, clock))
}

/// Builds the complete router: API endpoints, the optional shell, and the
/// transport limits that keep the service from being a free amplifier.
pub fn router(state: &AppState) -> Router {
    let limits = &state.config().limits;
    api::router(state.clone())
        .merge(shell::router(state))
        .layer(axum::extract::DefaultBodyLimit::max(limits.max_body_bytes))
        .layer(TimeoutLayer::with_status_code(
            http::StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(limits.request_timeout_secs.max(1)),
        ))
        .layer(ConcurrencyLimitLayer::new(
            limits.max_concurrent_requests.max(1),
        ))
        // A panic in a handler must become a failed request, not a dropped
        // connection and a poisoned worker.
        .layer(CatchPanicLayer::new())
}

/// Runs the service until `shutdown` resolves.
pub async fn serve(
    state: AppState,
    listener: tokio::net::TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServerError> {
    let (stop, watch_rx) = watch::channel(false);
    let collector = tokio::spawn(collector::run(
        state.store_handle(),
        Clock::System,
        state.config().collection.clone(),
        watch_rx,
    ));

    let app = router(&state);
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.await;
        })
        .await;

    let _ = stop.send(true);
    let _ = collector.await;
    state.store().flush().await?;
    result.map_err(ServerError::from)
}
