//! The five generic endpoints (§16.1) and the rules that make them uniform.

use std::time::{Duration as StdDuration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use fubix_proto::codec::{Decode, Encode};
use fubix_proto::crypto::random;
use fubix_proto::objects::{Discriminator, ObjectKind};
use fubix_proto::padding::{self, Profile};
use fubix_proto::wire::{
    self, CasRequest, CreateRequest, FetchRequest, Operation, PurgeRequest, QuotaRequest,
    RejectionCode, ResponseKind, body_hash, endpoint,
};
use fubix_store::{CasCommand, CreateCommand, PurgeCommand, StoreError};
use http::StatusCode;

use crate::admission::Verdict;
use crate::ops::ServerMetrics;
use crate::state::AppState;

/// The padding profile used for transport frames.
const FRAME_PROFILE: Profile = Profile::PowerOfTwo;

/// Headroom reserved inside `padding::MAX_PAYLOAD` for `StoredObject` metadata
/// and up to 256 `ServerAuthority` records so an accepted object can never
/// silently become unfetchable on `POST /v10/object/fetch`.
const STORED_RESPONSE_HEADROOM: usize = 128 * 1024;

/// Maximum canonical `SealedObject` byte length guaranteed to round-trip
/// through `ResponseKind::Object(StoredObject)` inside `padding::MAX_PAYLOAD`.
pub const MAX_STORED_PAYLOAD_BYTES: usize = padding::MAX_PAYLOAD - STORED_RESPONSE_HEADROOM;

/// Builds the API router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route(endpoint::FETCH, post(fetch))
        .route(endpoint::CREATE, post(create))
        .route(endpoint::CAS, post(compare_and_swap))
        .route(endpoint::PURGE, post(purge))
        .route(endpoint::QUOTA, post(quota))
        .with_state(state)
}

/// A protocol answer, plus whether it should be delayed to the failure floor.
struct Answer {
    body: Vec<u8>,
    uniform: bool,
}

impl Answer {
    fn ok<T: Encode>(value: &T) -> Self {
        if let Some(body) = try_frame(value) {
            Self {
                body,
                uniform: false,
            }
        } else {
            tracing::error!("protocol response exceeded maximum padding class");
            Self::uniform(&ResponseKind::Unavailable)
        }
    }

    fn uniform<T: Encode>(value: &T) -> Self {
        Self {
            body: frame(value),
            uniform: true,
        }
    }
}

fn try_frame<T: Encode>(value: &T) -> Option<Vec<u8>> {
    padding::pad(FRAME_PROFILE, &value.to_canonical()).ok()
}

fn frame<T: Encode>(value: &T) -> Vec<u8> {
    try_frame(value).unwrap_or_else(|| {
        tracing::error!("fallback response framing failed");
        padding::pad(FRAME_PROFILE, &ResponseKind::Unavailable.to_canonical()).unwrap_or_default()
    })
}

fn parse<T: Decode>(body: &Bytes) -> Option<T> {
    let payload = padding::unpad(body).ok()?;
    T::from_canonical(payload).ok()
}

/// Renders an answer, holding failures to the configured latency floor.
///
/// Crucially, callers drop their `work_permits` semaphore guard **before**
/// awaiting `respond`, so failure-floor sleeping never starves worker slots.
async fn respond(state: &AppState, started: Instant, answer: Answer) -> Response {
    if answer.uniform {
        ServerMetrics::inc(&state.metrics().api_unavailable);
        let limits = &state.config().limits;
        let jitter =
            random::random_below(limits.failure_latency_jitter_ms.saturating_add(1)).unwrap_or(0);
        let floor =
            StdDuration::from_millis(limits.failure_latency_floor_ms.saturating_add(jitter));
        let elapsed = started.elapsed();
        if let Some(remaining) = floor.checked_sub(elapsed) {
            tokio::time::sleep(remaining).await;
        }
    }
    ServerMetrics::add(&state.metrics().egress_bytes, answer.body.len() as u64);
    let mut response = (StatusCode::OK, answer.body).into_response();
    let headers = response.headers_mut();
    for (name, value) in crate::security::api_headers() {
        headers.insert(name, value);
    }
    response
}

fn malformed(state: &AppState) -> Response {
    ServerMetrics::inc(&state.metrics().api_malformed);
    let mut response = (
        StatusCode::BAD_REQUEST,
        frame(&ResponseKind::Rejected(RejectionCode::Malformed)),
    )
        .into_response();
    let headers = response.headers_mut();
    for (name, value) in crate::security::api_headers() {
        headers.insert(name, value);
    }
    response
}

fn overloaded() -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        frame(&ResponseKind::Rejected(RejectionCode::RateLimited)),
    )
        .into_response();
    let headers = response.headers_mut();
    for (name, value) in crate::security::api_headers() {
        headers.insert(name, value);
    }
    response
}

async fn fetch(State(state): State<AppState>, body: Bytes) -> Response {
    ServerMetrics::inc(&state.metrics().api_requests);
    let started = Instant::now();
    let Ok(permit) = state.work_permits().try_acquire() else {
        return overloaded();
    };
    let Some(request) = parse::<FetchRequest>(&body) else {
        drop(permit);
        return malformed(&state);
    };

    let answer = match state.store().fetch(request.locator, state.now()).await {
        Ok(Some(found)) => match found.into_wire() {
            Ok(object) => {
                let candidate = Answer::ok(&ResponseKind::Object(Box::new(object)));
                if state.egress().try_consume(candidate.body.len()) {
                    candidate
                } else {
                    ServerMetrics::inc(&state.metrics().egress_throttled);
                    Answer::ok(&ResponseKind::Rejected(RejectionCode::RateLimited))
                }
            }
            Err(error) => {
                tracing::error!(error = %error, "stored object could not be rendered");
                Answer::uniform(&ResponseKind::Unavailable)
            }
        },
        Ok(None) => Answer::uniform(&ResponseKind::Unavailable),
        Err(error) => {
            tracing::error!(error = %error, "fetch failed");
            Answer::uniform(&ResponseKind::Unavailable)
        }
    };
    drop(permit);
    respond(&state, started, answer).await
}

async fn create(State(state): State<AppState>, body: Bytes) -> Response {
    ServerMetrics::inc(&state.metrics().api_requests);
    let started = Instant::now();
    let Ok(permit) = state.work_permits().try_acquire() else {
        return overloaded();
    };
    let Some(request) = parse::<CreateRequest>(&body) else {
        drop(permit);
        return malformed(&state);
    };
    let now = state.now();

    let create_header_valid = request.kind == request.payload.header.kind
        && request.request.context.key_epoch == request.payload.header.key_epoch
        && (!request.kind.is_mutable()
            || request.payload.header.discriminator == Discriminator::from_generation(1));
    if request.request.context.operation != Operation::Create
        || !is_creatable(request.kind)
        || !create_header_valid
    {
        drop(permit);
        return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
    }

    let payload = request.payload.to_canonical();
    let max_stored = state
        .config()
        .limits
        .max_body_bytes
        .min(MAX_STORED_PAYLOAD_BYTES);
    if payload.len() > max_stored {
        drop(permit);
        return respond(
            &state,
            started,
            Answer::ok(&ResponseKind::Rejected(RejectionCode::TooLarge)),
        )
        .await;
    }
    if request.request.context.body_hash != body_hash(&payload) {
        drop(permit);
        return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
    }

    match state.admission().evaluate_for_size(
        &request.admission,
        request.request.context.locator,
        request.request.context.body_hash,
        payload.len(),
        now,
    ) {
        Verdict::Admitted => {
            ServerMetrics::inc(&state.metrics().admission_accepted);
        }
        Verdict::Challenge(challenge) => {
            ServerMetrics::inc(&state.metrics().admission_challenges);
            drop(permit);
            return respond(
                &state,
                started,
                Answer::ok(&ResponseKind::Challenge(*challenge)),
            )
            .await;
        }
        Verdict::Refused(code) => {
            ServerMetrics::inc(&state.metrics().admission_refused);
            drop(permit);
            return respond(&state, started, Answer::ok(&ResponseKind::Rejected(code))).await;
        }
    }

    let command = CreateCommand {
        locator: request.request.context.locator,
        kind: request.kind,
        payload,
        authorities: request.authorities,
        request: request.request,
        now,
        control_anchor: request.control_anchor,
    };
    let answer = match state.store().create(command).await {
        Ok(outcome) => outcome_answer(outcome),
        Err(StoreError::StorageFull) => {
            ServerMetrics::inc(&state.metrics().api_storage_full);
            tracing::warn!("create rejected: global storage capacity or disk waterline reached");
            Answer::ok(&ResponseKind::Rejected(RejectionCode::RateLimited))
        }
        Err(error) => {
            tracing::error!(error = %error, "create failed");
            Answer::uniform(&ResponseKind::Unavailable)
        }
    };
    drop(permit);
    respond(&state, started, answer).await
}

async fn compare_and_swap(State(state): State<AppState>, body: Bytes) -> Response {
    ServerMetrics::inc(&state.metrics().api_requests);
    let started = Instant::now();
    let Ok(permit) = state.work_permits().try_acquire() else {
        return overloaded();
    };
    let Some(request) = parse::<CasRequest>(&body) else {
        drop(permit);
        return malformed(&state);
    };
    let now = state.now();

    let Some(next_generation) = request.request.context.expected_generation.checked_add(1) else {
        drop(permit);
        return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
    };
    let cas_header_valid = request.payload.header.kind.is_mutable()
        && request.request.context.key_epoch == request.payload.header.key_epoch
        && request.payload.header.discriminator == Discriminator::from_generation(next_generation);
    if !request.request.context.operation.is_compare_and_swap() || !cas_header_valid {
        drop(permit);
        return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
    }

    let payload = request.payload.to_canonical();
    let max_stored = state
        .config()
        .limits
        .max_body_bytes
        .min(MAX_STORED_PAYLOAD_BYTES);
    if payload.len() > max_stored {
        drop(permit);
        return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
    }

    let command = CasCommand {
        locator: request.request.context.locator,
        payload,
        authorities: request.authorities,
        request: request.request,
        now,
    };
    let answer = match state.store().compare_and_swap(command).await {
        Ok(outcome) => outcome_answer(outcome),
        Err(StoreError::StorageFull) => {
            ServerMetrics::inc(&state.metrics().api_storage_full);
            tracing::warn!("compare-and-swap rejected: storage capacity or disk waterline reached");
            Answer::uniform(&ResponseKind::Unavailable)
        }
        Err(error) => {
            tracing::error!(error = %error, "compare-and-swap failed");
            Answer::uniform(&ResponseKind::Unavailable)
        }
    };
    drop(permit);
    respond(&state, started, answer).await
}

async fn purge(State(state): State<AppState>, body: Bytes) -> Response {
    ServerMetrics::inc(&state.metrics().api_requests);
    let started = Instant::now();
    let Ok(permit) = state.work_permits().try_acquire() else {
        return overloaded();
    };
    let Some(request) = parse::<PurgeRequest>(&body) else {
        drop(permit);
        return malformed(&state);
    };
    let now = state.now();

    if !matches!(
        request.request.context.operation,
        Operation::Purge | Operation::Delete | Operation::CompactHistory
    ) {
        drop(permit);
        return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
    }

    let command = PurgeCommand {
        compaction: request.compaction,
        locator: request.request.context.locator,
        targets: request.targets,
        request: request.request,
        now,
        manifest: request.manifest,
        batch_index: request.batch_index,
        finalize: request.finalize,
    };
    let answer = match state.store().purge(command).await {
        Ok(outcome) => outcome_answer(outcome),
        Err(error) => {
            tracing::error!(error = %error, "purge failed");
            Answer::uniform(&ResponseKind::Unavailable)
        }
    };
    drop(permit);
    respond(&state, started, answer).await
}

async fn quota(State(state): State<AppState>, body: Bytes) -> Response {
    ServerMetrics::inc(&state.metrics().api_requests);
    let started = Instant::now();
    let Ok(permit) = state.work_permits().try_acquire() else {
        return overloaded();
    };
    let Some(request) = parse::<QuotaRequest>(&body) else {
        drop(permit);
        return malformed(&state);
    };

    let answer = match request {
        QuotaRequest::Quote => Answer::ok(&state.admission().quote()),
    };
    drop(permit);
    respond(&state, started, answer).await
}

fn outcome_answer(outcome: fubix_store::Outcome) -> Answer {
    let response = ResponseKind::from(outcome);
    if matches!(response, ResponseKind::Unavailable) {
        Answer::uniform(&response)
    } else {
        Answer::ok(&response)
    }
}

/// Whether a kind may be created through the public API.
const fn is_creatable(kind: ObjectKind) -> bool {
    matches!(
        kind,
        ObjectKind::Head
            | ObjectKind::Revision
            | ObjectKind::Visibility
            | ObjectKind::CatalogSlot
            | ObjectKind::Attachment
            | ObjectKind::GrantEnvelope
            | ObjectKind::HeadTransition
            | ObjectKind::HeadAuthorization
    )
}

/// Re-exported for tests and for the client's transport, so that both sides
/// frame requests identically.
pub const fn frame_profile() -> Profile {
    FRAME_PROFILE
}

/// Frames a request body exactly as the server expects it.
pub fn frame_request<T: Encode>(value: &T) -> Result<Vec<u8>, padding::PaddingError> {
    wire::frame(FRAME_PROFILE, value)
}

/// Parses a response body produced by this server.
pub fn parse_response(body: &[u8]) -> Result<ResponseKind, fubix_proto::codec::CodecError> {
    wire::unframe(body)
}
