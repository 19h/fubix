//! Internal operations endpoints: liveness, readiness, and Prometheus metrics.
//!
//! Bound strictly to a loopback ops listener (never exposed to public clients)
//! and exports only aggregate scalar counters — never locators, client IPs,
//! Drop scopes, or request metadata (§16.4, §6.2.21).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{HeaderValue, StatusCode, header};

use crate::state::AppState;

/// Aggregate, locator-free server telemetry counters.
#[derive(Debug, Default)]
pub struct ServerMetrics {
    /// Total HTTP API requests received.
    pub api_requests: AtomicU64,
    /// API requests returning uniform `Unavailable`.
    pub api_unavailable: AtomicU64,
    /// API requests returning `400 Bad Request` (malformed framing).
    pub api_malformed: AtomicU64,
    /// API requests rejected due to storage capacity/waterline limits.
    pub api_storage_full: AtomicU64,
    /// Admission PoW challenges issued.
    pub admission_challenges: AtomicU64,
    /// Admission PoW solutions accepted.
    pub admission_accepted: AtomicU64,
    /// Admission PoW solutions refused (invalid or replayed).
    pub admission_refused: AtomicU64,
    /// Responses throttled by the global egress budget.
    pub egress_throttled: AtomicU64,
    /// Total response body bytes served by API and shell.
    pub egress_bytes: AtomicU64,
    /// Currently open TCP/TLS client connections.
    pub active_connections: AtomicU64,
    /// Connections rejected because `max_connections` was reached.
    pub rejected_connections: AtomicU64,
    /// Completed collector passes.
    pub collector_passes: AtomicU64,
    /// Collector passes that observed at least one deferred shard/op error.
    pub collector_errors: AtomicU64,
}

impl ServerMetrics {
    pub(crate) fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn add(counter: &AtomicU64, value: u64) {
        counter.fetch_add(value, Ordering::Relaxed);
    }
}

/// Builds the internal operations router (`/livez`, `/readyz`, `/metrics`).
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/livez", get(livez))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .with_state(state)
}

async fn livez() -> Response {
    (StatusCode::OK, "ok\n").into_response()
}

async fn readyz(State(state): State<AppState>) -> Response {
    if state.store().is_healthy() {
        (StatusCode::OK, "ready\n").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n").into_response()
    }
}

async fn metrics(State(state): State<AppState>) -> Response {
    let body = render_prometheus(&state);
    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Renders aggregate Prometheus text exposition format.
#[expect(
    clippy::too_many_lines,
    reason = "emits each scalar Prometheus metric explicitly"
)]
pub fn render_prometheus(state: &AppState) -> String {
    let store_stats = state.store().stats();
    let usage = state.store().usage();
    let m = state.metrics();

    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "# HELP fubix_store_fetches_total Store fetch calls.");
    let _ = writeln!(out, "# TYPE fubix_store_fetches_total counter");
    let _ = writeln!(out, "fubix_store_fetches_total {}", store_stats.fetches);
    let _ = writeln!(out, "# HELP fubix_store_fetch_hits_total Store fetch hits.");
    let _ = writeln!(out, "# TYPE fubix_store_fetch_hits_total counter");
    let _ = writeln!(
        out,
        "fubix_store_fetch_hits_total {}",
        store_stats.fetch_hits
    );
    let _ = writeln!(out, "# HELP fubix_store_mutations_total Store mutations.");
    let _ = writeln!(out, "# TYPE fubix_store_mutations_total counter");
    let _ = writeln!(out, "fubix_store_mutations_total {}", store_stats.mutations);
    let _ = writeln!(
        out,
        "# HELP fubix_store_unavailable_total Store unavailable answers."
    );
    let _ = writeln!(out, "# TYPE fubix_store_unavailable_total counter");
    let _ = writeln!(
        out,
        "fubix_store_unavailable_total {}",
        store_stats.unavailable
    );
    let _ = writeln!(
        out,
        "# HELP fubix_store_rejected_total Store post-auth rejections."
    );
    let _ = writeln!(out, "# TYPE fubix_store_rejected_total counter");
    let _ = writeln!(out, "fubix_store_rejected_total {}", store_stats.rejected);
    let _ = writeln!(
        out,
        "# HELP fubix_store_commits_total Durable shard commits."
    );
    let _ = writeln!(out, "# TYPE fubix_store_commits_total counter");
    let _ = writeln!(out, "fubix_store_commits_total {}", store_stats.commits);
    let _ = writeln!(
        out,
        "# HELP fubix_store_batched_jobs_total Coalesced shard jobs."
    );
    let _ = writeln!(out, "# TYPE fubix_store_batched_jobs_total counter");
    let _ = writeln!(
        out,
        "fubix_store_batched_jobs_total {}",
        store_stats.batched_jobs
    );
    let _ = writeln!(
        out,
        "# HELP fubix_store_collected_total Expired objects reclaimed."
    );
    let _ = writeln!(out, "# TYPE fubix_store_collected_total counter");
    let _ = writeln!(out, "fubix_store_collected_total {}", store_stats.collected);

    let _ = writeln!(
        out,
        "# HELP fubix_store_live_objects Approximate live objects."
    );
    let _ = writeln!(out, "# TYPE fubix_store_live_objects gauge");
    let _ = writeln!(out, "fubix_store_live_objects {}", usage.live_objects);
    let _ = writeln!(
        out,
        "# HELP fubix_store_live_bytes Approximate live payload bytes."
    );
    let _ = writeln!(out, "# TYPE fubix_store_live_bytes gauge");
    let _ = writeln!(out, "fubix_store_live_bytes {}", usage.live_bytes);
    let _ = writeln!(
        out,
        "# HELP fubix_store_disk_bytes Total redb shard bytes on disk."
    );
    let _ = writeln!(out, "# TYPE fubix_store_disk_bytes gauge");
    let _ = writeln!(out, "fubix_store_disk_bytes {}", usage.disk_bytes);
    if let Some(free) = usage.free_disk_bytes {
        let _ = writeln!(
            out,
            "# HELP fubix_store_free_disk_bytes Filesystem free bytes."
        );
        let _ = writeln!(out, "# TYPE fubix_store_free_disk_bytes gauge");
        let _ = writeln!(out, "fubix_store_free_disk_bytes {free}");
    }
    let _ = writeln!(
        out,
        "# HELP fubix_store_healthy Store readiness indicator (1=ready)."
    );
    let _ = writeln!(out, "# TYPE fubix_store_healthy gauge");
    let _ = writeln!(
        out,
        "fubix_store_healthy {}",
        u8::from(state.store().is_healthy())
    );

    let _ = writeln!(out, "# TYPE fubix_api_requests_total counter");
    let _ = writeln!(
        out,
        "fubix_api_requests_total {}",
        m.api_requests.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_api_unavailable_total counter");
    let _ = writeln!(
        out,
        "fubix_api_unavailable_total {}",
        m.api_unavailable.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_api_malformed_total counter");
    let _ = writeln!(
        out,
        "fubix_api_malformed_total {}",
        m.api_malformed.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_api_storage_full_total counter");
    let _ = writeln!(
        out,
        "fubix_api_storage_full_total {}",
        m.api_storage_full.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_admission_challenges_total counter");
    let _ = writeln!(
        out,
        "fubix_admission_challenges_total {}",
        m.admission_challenges.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_admission_accepted_total counter");
    let _ = writeln!(
        out,
        "fubix_admission_accepted_total {}",
        m.admission_accepted.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_admission_refused_total counter");
    let _ = writeln!(
        out,
        "fubix_admission_refused_total {}",
        m.admission_refused.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_egress_throttled_total counter");
    let _ = writeln!(
        out,
        "fubix_egress_throttled_total {}",
        m.egress_throttled.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_egress_bytes_total counter");
    let _ = writeln!(
        out,
        "fubix_egress_bytes_total {}",
        m.egress_bytes.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_active_connections gauge");
    let _ = writeln!(
        out,
        "fubix_active_connections {}",
        m.active_connections.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_rejected_connections_total counter");
    let _ = writeln!(
        out,
        "fubix_rejected_connections_total {}",
        m.rejected_connections.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_collector_passes_total counter");
    let _ = writeln!(
        out,
        "fubix_collector_passes_total {}",
        m.collector_passes.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE fubix_collector_errors_total counter");
    let _ = writeln!(
        out,
        "fubix_collector_errors_total {}",
        m.collector_errors.load(Ordering::Relaxed)
    );
    out
}
