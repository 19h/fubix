//! HTTP server for `fubix-witnessd`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use fubix_proto::codec::{Decode, Encode};
use fubix_proto::time::Timestamp;
use http::{HeaderValue, StatusCode, header};
use tower::limit::ConcurrencyLimitLayer;
use tower_http::limit::RequestBodyLimitLayer;

use crate::config::WitnessConfig;
use crate::store::{WitnessError, WitnessStore};
use crate::wire::{
    ConsistencyRequest, ENDPOINT_CONSISTENCY, ENDPOINT_LIVEZ, ENDPOINT_READYZ, ENDPOINT_STH,
    ENDPOINT_SUBMIT, SubmitRequest,
};

/// Largest CBOR request body accepted by the witness API (64 KiB).
const MAX_WITNESS_REQUEST_BYTES: usize = 64 << 10;

const WITNESS_CSP: &str = "default-src 'none'; frame-ancestors 'none'; sandbox";

/// Shared application state for the witness HTTP router.
#[derive(Debug, Clone)]
pub struct WitnessApp {
    store: Arc<WitnessStore>,
    workers: Arc<tokio::sync::Semaphore>,
}

impl WitnessApp {
    /// Creates application state backed by `store`.
    pub fn new(store: Arc<WitnessStore>) -> Self {
        Self {
            store,
            workers: Arc::new(tokio::sync::Semaphore::new(
                WitnessConfig::default().max_in_flight,
            )),
        }
    }

    /// Accesses the underlying durable witness store.
    pub const fn store(&self) -> &Arc<WitnessStore> {
        &self.store
    }
}

/// Builds the witness HTTP router with strict security headers and bounded limits.
pub fn router(store: Arc<WitnessStore>, max_in_flight: usize) -> Router {
    let app = WitnessApp {
        store,
        workers: Arc::new(tokio::sync::Semaphore::new(max_in_flight.max(1))),
    };
    Router::new()
        .route(ENDPOINT_LIVEZ, get(livez))
        .route(ENDPOINT_READYZ, get(readyz))
        .route(ENDPOINT_STH, get(sth))
        .route(ENDPOINT_SUBMIT, post(submit))
        .route(ENDPOINT_CONSISTENCY, post(consistency))
        .route(fubix_proto::witness::RANGE_ENDPOINT, post(historical_path))
        .with_state(app)
        .layer(RequestBodyLimitLayer::new(MAX_WITNESS_REQUEST_BYTES))
        .layer(ConcurrencyLimitLayer::new(max_in_flight.max(1)))
}

/// Runs the witness HTTP server until `shutdown` resolves.
pub async fn serve(
    config: WitnessConfig,
    store: Arc<WitnessStore>,
    shutdown: impl core::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let local = listener.local_addr()?;
    tracing::info!(
        address = %local,
        witness_key = %hex_key(&store.verifying_key().to_bytes()),
        tree_size = store.tree_size(),
        "fubix-witnessd listening"
    );
    let app = router(store, config.max_in_flight).layer(
        tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            config.request_timeout(),
        ),
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

fn current_timestamp() -> Timestamp {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    Timestamp::from_secs(secs)
}

fn hex_key(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

fn apply_headers(mut response: Response, content_type: &'static str) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(WITNESS_CSP),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

fn cbor_ok(payload: Vec<u8>) -> Response {
    apply_headers(
        (StatusCode::OK, payload).into_response(),
        "application/octet-stream",
    )
}

fn error_response(status: StatusCode, message: &'static str) -> Response {
    apply_headers(
        (status, message).into_response(),
        "text/plain; charset=utf-8",
    )
}

async fn livez() -> Response {
    apply_headers(
        (StatusCode::OK, "{\"live\":true}\n").into_response(),
        "application/json",
    )
}

async fn readyz(State(app): State<WitnessApp>) -> Response {
    let Ok(permit) = Arc::clone(&app.workers).try_acquire_owned() else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "witness busy");
    };
    let store = Arc::clone(&app.store);
    let Ok(Ok(size)) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store.ready_size()
    })
    .await
    else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "witness unavailable");
    };
    let body = serde_json::json!({
        "ready": true,
        "tree_size": size,
        "witness_key": hex_key(&app.store.verifying_key().to_bytes()),
    })
    .to_string();
    apply_headers((StatusCode::OK, body).into_response(), "application/json")
}

async fn sth(State(app): State<WitnessApp>) -> Response {
    let Ok(permit) = Arc::clone(&app.workers).try_acquire_owned() else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "witness busy");
    };
    let store = Arc::clone(&app.store);
    let now = current_timestamp();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store.signed_tree_head(now)
    })
    .await;
    match result {
        Ok(Ok(tree_head)) => cbor_ok(tree_head.to_canonical()),
        Ok(Err(error)) => {
            tracing::error!(error = %error, "failed to sign witness tree head");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "witness storage failure")
        }
        Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "witness worker failed"),
    }
}

async fn submit(State(app): State<WitnessApp>, body: Bytes) -> Response {
    let Ok(request) = SubmitRequest::from_canonical(&body) else {
        return error_response(StatusCode::BAD_REQUEST, "malformed submit request");
    };
    let Ok(permit) = Arc::clone(&app.workers).try_acquire_owned() else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "witness busy");
    };
    let store = Arc::clone(&app.store);
    let now = current_timestamp();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store.submit(
            request.manifest_generation,
            request.manifest_digest,
            request.prior_tree_size,
            now,
        )
    })
    .await;

    match result {
        Ok(Err(WitnessError::Full)) => {
            error_response(StatusCode::INSUFFICIENT_STORAGE, "witness log full")
        }
        Ok(Ok(checkpoint)) => cbor_ok(checkpoint.to_canonical()),
        Ok(Err(WitnessError::InvalidRange { .. })) => {
            error_response(StatusCode::BAD_REQUEST, "prior_tree_size exceeds log size")
        }
        Ok(Err(error)) => {
            tracing::error!(error = %error, "witness submission failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "witness storage failure")
        }
        Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "witness worker failed"),
    }
}

async fn consistency(State(app): State<WitnessApp>, body: Bytes) -> Response {
    let Ok(request) = ConsistencyRequest::from_canonical(&body) else {
        return error_response(StatusCode::BAD_REQUEST, "malformed consistency request");
    };
    let Ok(permit) = Arc::clone(&app.workers).try_acquire_owned() else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "witness busy");
    };
    let store = Arc::clone(&app.store);
    let now = current_timestamp();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store.consistency(request.old_size, now)
    })
    .await;

    match result {
        Ok(Ok(response)) => cbor_ok(response.to_canonical()),
        Ok(Err(WitnessError::InvalidRange { .. })) => {
            error_response(StatusCode::BAD_REQUEST, "old_size exceeds log size")
        }
        Ok(Err(error)) => {
            tracing::error!(error = %error, "witness consistency query failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "witness storage failure")
        }
        Err(_) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "witness worker failed"),
    }
}

async fn historical_path(State(app): State<WitnessApp>, body: Bytes) -> Response {
    let Ok(range) = fubix_proto::witness::ConsistencyRange::from_canonical(&body) else {
        return error_response(StatusCode::BAD_REQUEST, "malformed log range");
    };
    let Ok(permit) = app.workers.try_acquire_owned() else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "witness busy");
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        app.store.historical_path(range)
    })
    .await
    {
        Ok(Ok(path)) => cbor_ok(path.to_canonical()),
        Ok(Err(WitnessError::InvalidRange { .. })) => {
            error_response(StatusCode::BAD_REQUEST, "invalid log range")
        }
        _ => error_response(StatusCode::INTERNAL_SERVER_ERROR, "witness storage failure"),
    }
}
