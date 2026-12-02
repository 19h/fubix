//! # fubix Drop service
//!
//! The server half of the fubix protocol: five generic endpoints over an opaque
//! object store, with one-use proof-of-work admission, global storage/egress
//! budgets, hardened HTTP/1+2/TLS serving, internal ops endpoints, and
//! deliberately uniform failures.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod admission;
pub mod api;
pub mod collector;
pub mod config;
pub mod ops;
pub mod security;
pub mod shell;
pub mod state;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Router;
use axum::error_handling::HandleErrorLayer;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::timeout::TimeoutLayer;

pub use admission::{AdmissionPolicy, EgressBudget, Verdict};
pub use config::{Config, ConfigError, LogFormat};
pub use ops::ServerMetrics;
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
    /// Native TLS configuration failed.
    #[error("TLS configuration error: {0}")]
    Tls(String),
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

/// Builds the complete router: API endpoints, the optional shell, and layered
/// transport limits plus guaranteed security headers on every response.
pub fn router(state: &AppState) -> Router {
    let limits = &state.config().limits;
    let tls = state.config().tls.clone();
    // Allow extra concurrent handlers for responses sleeping in the failure
    // floor (active storage/crypto work is strictly capped by `work_permits`).
    let handler_concurrency = limits.max_concurrent_requests.saturating_mul(4).max(1);
    api::router(state.clone())
        .merge(shell::router(state))
        .layer(axum::extract::DefaultBodyLimit::max(limits.max_body_bytes))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(|_: tower::BoxError| async {
                    http::StatusCode::SERVICE_UNAVAILABLE
                }))
                .load_shed()
                .concurrency_limit(handler_concurrency),
        )
        .layer(TimeoutLayer::with_status_code(
            http::StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(limits.request_timeout_secs.max(1)),
        ))
        .layer(CatchPanicLayer::new())
        .layer(axum::middleware::from_fn(move |request, next| {
            security::ensure_security_headers(tls.clone(), request, next)
        }))
}

fn build_tls_acceptor(config: &config::TlsConfig) -> Result<Option<TlsAcceptor>, ServerError> {
    let (Some(cert_path), Some(key_path)) = (&config.cert_path, &config.key_path) else {
        return Ok(None);
    };
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|error| ServerError::Tls(format!("cannot read certificate chain: {error}")))?
        .collect::<Result<_, _>>()
        .map_err(|error| ServerError::Tls(format!("malformed certificate PEM: {error}")))?;
    if certs.is_empty() {
        return Err(ServerError::Tls(
            "certificate PEM contained no certificates".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|error| ServerError::Tls(format!("cannot read private key PEM: {error}")))?;
    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|error| ServerError::Tls(format!("invalid TLS key/certificate pair: {error}")))?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(TlsAcceptor::from(Arc::new(server_config))))
}

/// Runs the service with hardened HTTP/1+2 connection limits, Slowloris header
/// timeout, optional native TLS, optional loopback ops server, and bounded
/// graceful shutdown.
#[expect(
    clippy::too_many_lines,
    reason = "coordinates listener accept loop, TLS, ops server, collector, and bounded shutdown"
)]
pub async fn serve(
    state: AppState,
    listener: tokio::net::TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServerError> {
    let tls_acceptor = build_tls_acceptor(&state.config().tls)?;
    let (stop, watch_rx) = watch::channel(false);

    let collector = tokio::spawn(collector::run(
        state.store_handle(),
        state.clock(),
        state.config().collection.clone(),
        Some(state.metrics_handle()),
        watch_rx.clone(),
    ));

    let ops_task = if let Some(ops_addr) = state.config().ops.listen {
        let ops_listener = tokio::net::TcpListener::bind(ops_addr).await?;
        let ops_bound = ops_listener.local_addr()?;
        tracing::info!(address = %ops_bound, "fubixd ops listener ready (/livez, /readyz, /metrics)");
        let ops_app = ops::router(state.clone());
        let mut ops_stop = watch_rx.clone();
        Some(tokio::spawn(async move {
            let _ = axum::serve(ops_listener, ops_app)
                .with_graceful_shutdown(async move {
                    let _ = ops_stop.changed().await;
                })
                .await;
        }))
    } else {
        None
    };

    let app = router(&state);
    let limits = state.config().limits.clone();
    let conn_permits = Arc::new(Semaphore::new(limits.max_connections.max(1)));
    let graceful = GracefulShutdown::new();
    let mut shutdown_pin = std::pin::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown_pin => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::warn!(error = %error, "failed to accept TCP connection");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
                    ServerMetrics::inc(&state.metrics().rejected_connections);
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);

                let service = TowerToHyperService::new(app.clone());
                let mut builder = AutoServerBuilder::new(TokioExecutor::new());
                builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(limits.header_read_timeout_secs.max(1)))
                    .keep_alive(true);
                builder
                    .http2()
                    .timer(TokioTimer::new())
                    .max_concurrent_streams(limits.http2_max_concurrent_streams.max(1))
                    .keep_alive_interval(Some(Duration::from_secs(limits.idle_timeout_secs.max(10))))
                    .keep_alive_timeout(Duration::from_secs(10));

                let tls = tls_acceptor.clone();
                let metrics = state.metrics_handle();
                metrics.active_connections.fetch_add(1, Ordering::Relaxed);
                let watcher = graceful.watcher();

                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(acceptor) = tls {
                        match tokio::time::timeout(
                            Duration::from_secs(10),
                            acceptor.accept(stream),
                        )
                        .await
                        {
                            Ok(Ok(tls_stream)) => {
                                let io = TokioIo::new(tls_stream);
                                let conn = builder.serve_connection(io, service);
                                let _ = watcher.watch(conn).await;
                            }
                            Ok(Err(error)) => {
                                tracing::debug!(error = %error, "TLS handshake failed");
                            }
                            Err(_) => {
                                tracing::debug!("TLS handshake timed out");
                            }
                        }
                    } else {
                        let io = TokioIo::new(stream);
                        let conn = builder.serve_connection(io, service);
                        let _ = watcher.watch(conn).await;
                    }
                    metrics.active_connections.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }
    }

    let drain_timeout = Duration::from_secs(limits.shutdown_timeout_secs.max(1));
    if tokio::time::timeout(drain_timeout, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(
            timeout_secs = limits.shutdown_timeout_secs,
            "shutdown drain deadline elapsed with active connections remaining"
        );
    }

    let _ = stop.send(true);
    match tokio::time::timeout(drain_timeout, collector).await {
        Ok(Ok(())) => {}
        Ok(Err(join_err)) => tracing::error!(error = %join_err, "collector task panicked"),
        Err(_) => tracing::warn!("collector did not exit before shutdown deadline"),
    }
    if let Some(task) = ops_task {
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }
    state.store().flush().await?;
    Ok(())
}
