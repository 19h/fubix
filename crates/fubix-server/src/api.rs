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
use fubix_store::{CasCommand, CreateCommand, PurgeCommand};
use http::StatusCode;

use crate::admission::Verdict;
use crate::state::AppState;

/// The padding profile used for transport frames.
///
/// Fixed rather than negotiated: a per-request choice would itself be a
/// distinguisher, and §20.3 requires that frames be padded as well as objects.
const FRAME_PROFILE: Profile = Profile::PowerOfTwo;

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
        Self {
            body: frame(value),
            uniform: false,
        }
    }

    fn uniform<T: Encode>(value: &T) -> Self {
        Self {
            body: frame(value),
            uniform: true,
        }
    }
}

fn frame<T: Encode>(value: &T) -> Vec<u8> {
    padding::pad(FRAME_PROFILE, &value.to_canonical()).unwrap_or_else(|_| {
        // A protocol response cannot exceed the maximum padding class; if one
        // ever did, an empty frame is still a well-formed refusal.
        padding::pad(FRAME_PROFILE, &ResponseKind::Unavailable.to_canonical()).unwrap_or_default()
    })
}

fn parse<T: Decode>(body: &Bytes) -> Option<T> {
    let payload = padding::unpad(body).ok()?;
    T::from_canonical(payload).ok()
}

/// Renders an answer, holding failures to the configured latency floor.
///
/// §16.3 requires coarse-timing indistinguishability between missing, expired,
/// deleted, and unauthorized. Those four paths differ in how much work they do —
/// one is a B-tree miss, another is a signature verification — so without a floor
/// a stopwatch separates them. Waiting to a fixed floor plus jitter removes the
/// signal at the cost of latency on paths that were going to fail anyway.
async fn respond(state: &AppState, started: Instant, answer: Answer) -> Response {
    if answer.uniform {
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
    let mut response = (StatusCode::OK, answer.body).into_response();
    let headers = response.headers_mut();
    for (name, value) in crate::security::api_headers() {
        headers.insert(name, value);
    }
    response
}

/// A frame that could not be parsed at all.
///
/// This is a transport fault, not an answer about an object, so it is safe — and
/// useful — to distinguish. It reveals nothing: the same status comes back
/// whether or not any object exists.
fn malformed() -> Response {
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

async fn fetch(State(state): State<AppState>, body: Bytes) -> Response {
    let started = Instant::now();
    let Some(request) = parse::<FetchRequest>(&body) else {
        return malformed();
    };

    let answer = match state.store().fetch(request.locator, state.now()).await {
        Ok(Some(found)) => match found.into_wire() {
            Ok(object) => Answer::ok(&ResponseKind::Object(Box::new(object))),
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
    respond(&state, started, answer).await
}

async fn create(State(state): State<AppState>, body: Bytes) -> Response {
    let started = Instant::now();
    let Some(request) = parse::<CreateRequest>(&body) else {
        return malformed();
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
        return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
    }

    let payload = request.payload.to_canonical();
    if payload.len() > state.config().limits.max_body_bytes {
        return respond(
            &state,
            started,
            Answer::ok(&ResponseKind::Rejected(RejectionCode::TooLarge)),
        )
        .await;
    }
    if request.request.context.body_hash != body_hash(&payload) {
        return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
    }

    // Admission is evaluated before any storage work, so an unadmitted request
    // costs the server one MAC and one bounded BLAKE3 verification at most (§16.4).
    match state.admission().evaluate_for_size(
        &request.admission,
        request.request.context.locator,
        request.request.context.body_hash,
        payload.len(),
        now,
    ) {
        Verdict::Admitted => {}
        Verdict::Challenge(challenge) => {
            return respond(
                &state,
                started,
                Answer::ok(&ResponseKind::Challenge(*challenge)),
            )
            .await;
        }
        Verdict::Refused(code) => {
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
        Err(error) => {
            tracing::error!(error = %error, "create failed");
            Answer::uniform(&ResponseKind::Unavailable)
        }
    };
    respond(&state, started, answer).await
}

async fn compare_and_swap(State(state): State<AppState>, body: Bytes) -> Response {
    let started = Instant::now();
    let Some(request) = parse::<CasRequest>(&body) else {
        return malformed();
    };
    let now = state.now();

    let next_generation = request
        .request
        .context
        .expected_generation
        .saturating_add(1);
    let cas_header_valid = request.payload.header.kind.is_mutable()
        && request.request.context.key_epoch == request.payload.header.key_epoch
        && request.payload.header.discriminator == Discriminator::from_generation(next_generation);
    if !request.request.context.operation.is_compare_and_swap() || !cas_header_valid {
        return respond(&state, started, Answer::uniform(&ResponseKind::Unavailable)).await;
    }

    let payload = request.payload.to_canonical();
    if payload.len() > state.config().limits.max_body_bytes {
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
        Err(error) => {
            tracing::error!(error = %error, "compare-and-swap failed");
            Answer::uniform(&ResponseKind::Unavailable)
        }
    };
    respond(&state, started, answer).await
}

async fn purge(State(state): State<AppState>, body: Bytes) -> Response {
    let started = Instant::now();
    let Some(request) = parse::<PurgeRequest>(&body) else {
        return malformed();
    };
    let now = state.now();

    if !matches!(
        request.request.context.operation,
        Operation::Purge | Operation::Delete | Operation::CompactHistory
    ) {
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
    respond(&state, started, answer).await
}

async fn quota(State(state): State<AppState>, body: Bytes) -> Response {
    let started = Instant::now();
    let Some(request) = parse::<QuotaRequest>(&body) else {
        return malformed();
    };

    let answer = match request {
        QuotaRequest::Quote => Answer::ok(&state.admission().quote()),
    };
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
///
/// Written as an explicit allowlist so that a kind added to the protocol later
/// is *not* publicly creatable until someone decides that it should be.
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
