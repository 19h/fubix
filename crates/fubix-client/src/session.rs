//! The object-level client: one exchange per protocol operation.
//!
//! This layer knows about locators, sealed objects, and signed requests. It does
//! not know what a Drop is. Everything above it — revisions, Heads, Grants, the
//! Shelf — is built from these five calls, which keeps the surface that touches
//! the network small enough to audit in one sitting.
//!
//! It also owns the admission handshake. §21 makes anonymous admission a
//! structural requirement, and the resulting two-round-trip flow — attempt,
//! receive a challenge, solve it, re-attempt — is mechanical, so it is handled
//! here rather than in every caller.

use fubix_proto::witness::{ConsistencyPath, ConsistencyRange, SignedTreeHead, verify_consistency};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use fubix_proto::codec::{Decode, Encode};
use fubix_proto::crypto::{Digest, SigningKey, pow};
use fubix_proto::ids::{GrantId, Locator, RequestNonce};
use fubix_proto::objects::{ObjectKind, SealedObject};
use fubix_proto::suite::PROTOCOL_VERSION;
use fubix_proto::time::Timestamp;
use fubix_proto::wire::{
    Admission, CasRequest, CreateRequest, DestructiveReceipt, FetchRequest, MAX_PURGE_BATCHES,
    MAX_PURGE_TARGETS, MAX_PURGE_TOTAL_TARGETS, Operation, PurgeManifest, PurgeRequest,
    QuotaRequest, QuotaResponse, RejectionCode, RequestContext, ResponseKind, ServerAuthority,
    StoredObject, authority_set_hash, body_hash, compaction_body, destructive_request_commitment,
    endpoint, purge_body, purge_target_set_hash,
};

use crate::error::{ClientError, Result};
use crate::transport::{NetworkProfile, Transport, call, call_canonical, exchange};

/// One fully signed CAS request together with its exact canonical wire bytes.
///
/// The canonical bytes, rather than merely the nonce and intended successor,
/// are the unit persisted by the mutation journal and replayed after a crash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedCas {
    request: CasRequest,
    canonical: Vec<u8>,
}

impl PreparedCas {
    /// Reconstructs a prepared request from crash-surviving canonical bytes.
    pub fn from_canonical(canonical: &[u8]) -> Result<Self> {
        if canonical.len() > fubix_proto::wire::MAX_FRAME {
            return Err(ClientError::Verification(
                "prepared CAS request exceeds the protocol frame limit".into(),
            ));
        }
        let request = CasRequest::from_canonical(canonical)
            .map_err(|_| ClientError::LocalState("prepared CAS request is malformed".into()))?;
        if request.to_canonical() != canonical {
            return Err(ClientError::LocalState(
                "prepared CAS request is not canonical".into(),
            ));
        }
        Ok(Self {
            request,
            canonical: canonical.to_vec(),
        })
    }

    /// Exact unpadded canonical bytes to persist before the request is sent.
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }

    pub(crate) const fn request(&self) -> &CasRequest {
        &self.request
    }
}

/// Where the client's notion of "now" comes from.
///
/// Assumption `A-08`: device time is untrusted. It is used to *request* an
/// expiry and to stamp a revision the author admits to writing; the service
/// clamps the first against its own clock, and the second is labelled as
/// client-asserted wherever it is displayed.
#[derive(Debug, Clone)]
pub enum Clock {
    /// The system clock.
    System,
    /// A fixed instant, for tests.
    Fixed(Timestamp),
}

impl Clock {
    /// The current time.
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

/// How much work this client will do to be admitted.
///
/// A bound rather than a loop: a service under load can raise its difficulty, and
/// a client that solves whatever it is asked will burn a phone battery without
/// ever telling its user why. Exceeding the budget is a reported error.
pub const DEFAULT_ADMISSION_BUDGET: u64 = 1 << 22;

/// A connection to one service.
#[derive(Debug, Clone)]
pub struct Session {
    transport: Arc<dyn Transport>,
    witnesses: BTreeMap<fubix_proto::VerifyingKey, (Arc<dyn Transport>, String)>,
    verified_ranges: Arc<Mutex<VecDeque<(SignedTreeHead, SignedTreeHead)>>>,
    clock: Clock,
    admission_budget: u64,
}

impl Session {
    /// Opens a session over `transport`.
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            witnesses: BTreeMap::new(),
            verified_ranges: Arc::default(),
            clock: Clock::System,
            admission_budget: DEFAULT_ADMISSION_BUDGET,
        }
    }

    /// Register the proof endpoint of an explicitly pinned operator.
    pub fn add_witness_endpoint(
        &mut self,
        key: fubix_proto::VerifyingKey,
        transport: Arc<dyn Transport>,
        path: String,
    ) {
        self.witnesses.insert(key, (transport, path));
    }

    pub(crate) fn verified_ranges(&self) -> Vec<(SignedTreeHead, SignedTreeHead)> {
        self.verified_ranges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .copied()
            .collect()
    }

    pub(crate) async fn verify_checkpoint_floor(
        &self,
        head: &fubix_proto::objects::HeadState,
        manifest: Digest,
        previous: &fubix_proto::objects::Checkpoint,
    ) -> Result<()> {
        use crate::shelf::Shelf;
        let known = self.verified_ranges();
        if Shelf::verify_floor_with_ranges(head, manifest, previous, &known).is_ok() {
            return Ok(());
        }
        for prior in &previous.witness_tree_heads {
            let Some(receipt) = head
                .witnesses
                .iter()
                .find(|r| r.tree_head.witness == prior.witness)
            else {
                continue;
            };
            let next = receipt.tree_head;
            if prior.tree_size >= next.tree_size
                || known.contains(&(*prior, next))
                || receipt.verify_for(
                    receipt.manifest_generation,
                    receipt.manifest_digest,
                    prior.witness,
                    Some(prior),
                )
            {
                continue;
            }
            let Some((transport, path)) = self.witnesses.get(&prior.witness) else {
                continue;
            };
            let range = ConsistencyRange {
                old: prior.tree_size,
                new: next.tree_size,
            };
            let bytes = transport.send(path, range.to_canonical()).await?;
            let proof =
                ConsistencyPath::from_canonical(&bytes).map_err(|_| ClientError::Tampered)?;
            if !prior.verify()
                || !next.verify()
                || !verify_consistency(range.old, prior.root, range.new, next.root, &proof.0)
            {
                return Err(ClientError::Verification(
                    "witness historical consistency proof failed".into(),
                ));
            }
            let mut verified = self
                .verified_ranges
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if verified.len() >= 64 {
                verified.pop_front();
            }
            verified.push_back((*prior, next));
        }
        Shelf::verify_floor_with_ranges(head, manifest, previous, &self.verified_ranges())
    }

    /// Replaces the clock, for tests.
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the admission work budget.
    #[must_use]
    pub const fn with_admission_budget(mut self, budget: u64) -> Self {
        self.admission_budget = budget;
        self
    }

    /// The current time, by this client's clock.
    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// The network profile in force, for the security-state panel.
    pub fn network_profile(&self) -> NetworkProfile {
        self.transport.profile()
    }

    /// The service origin.
    pub fn origin(&self) -> &str {
        self.transport.origin()
    }

    /// Asks the service what admission currently costs.
    pub async fn quota(&self) -> Result<QuotaResponse> {
        exchange(
            self.transport.as_ref(),
            endpoint::QUOTA,
            &QuotaRequest::Quote,
        )
        .await
        .map_err(ClientError::from)
    }

    /// Fetches an object, or `None` if the service will not serve it.
    pub async fn fetch(&self, locator: Locator) -> Result<Option<StoredObject>> {
        let response = call(
            self.transport.as_ref(),
            endpoint::FETCH,
            &FetchRequest { locator },
        )
        .await?;
        match response {
            ResponseKind::Object(object) => {
                // The server does not choose what it returns: the locator it was
                // asked for is bound into the object's associated data, so a
                // substituted object fails to open rather than being trusted.
                Ok(Some(*object))
            }
            ResponseKind::Unavailable => Ok(None),
            other => Err(unexpected(&other)),
        }
    }

    /// Creates an object, performing the admission handshake if required.
    #[expect(
        clippy::too_many_arguments,
        reason = "creating an object binds its full context"
    )]
    pub async fn create(
        &self,
        kind: ObjectKind,
        locator: Locator,
        payload: SealedObject,
        authorities: Vec<ServerAuthority>,
        control: Option<(Locator, u64, Digest)>,
        signer: &SigningKey,
        grant: GrantId,
        requested_expiry: Timestamp,
    ) -> Result<Accepted> {
        let body = fubix_proto::codec::Encode::to_canonical(&payload);
        let control_anchor = control.map(|(anchor, _, _)| anchor);
        let context = RequestContext {
            protocol_version: PROTOCOL_VERSION,
            operation: Operation::Create,
            locator,
            expected_generation: control.map_or(0, |(_, generation, _)| generation),
            request_nonce: RequestNonce::random()?,
            body_hash: body_hash(&body),
            authority_set_hash: authority_set_hash(Some(&authorities)),
            requested_expiry,
            grant_id: grant,
            key_epoch: payload.header.key_epoch,
            control_anchor,
            expected_manifest: control.map(|(_, _, manifest)| manifest),
            object_kind: kind,
        };
        let mut request = CreateRequest {
            request: context.sign(signer),
            kind,
            payload,
            authorities,
            admission: Admission::None,
            control_anchor,
        };

        // Retry up to 2 PoW challenges to survive an admission epoch bucket
        // rollover between receiving the challenge and submitting the solution.
        let mut response = call(self.transport.as_ref(), endpoint::CREATE, &request).await?;
        for _ in 0..2 {
            let ResponseKind::Challenge(challenge) = response else {
                break;
            };
            #[cfg(not(target_family = "wasm"))]
            let (challenge, solution) = solve_admission(challenge, self.admission_budget).await?;
            #[cfg(target_family = "wasm")]
            let (challenge, solution) = solve_admission(challenge, self.admission_budget)?;
            request.admission = Admission::ProofOfWork {
                challenge,
                solution,
            };
            response = call(self.transport.as_ref(), endpoint::CREATE, &request).await?;
        }
        accepted(response)
    }

    /// Replaces a mutable object at an expected generation.
    #[expect(
        clippy::too_many_arguments,
        reason = "a signed mutation binds eight distinct fields"
    )]
    pub async fn compare_and_swap(
        &self,
        operation: Operation,
        locator: Locator,
        expected_generation: u64,
        expected_manifest: Option<Digest>,
        payload: SealedObject,
        authorities: Option<Vec<ServerAuthority>>,
        signer: &SigningKey,
        grant: GrantId,
        requested_expiry: Timestamp,
    ) -> Result<Accepted> {
        self.compare_and_swap_with_nonce(
            operation,
            locator,
            expected_generation,
            expected_manifest,
            payload,
            authorities,
            signer,
            grant,
            requested_expiry,
            RequestNonce::random()?,
        )
        .await
    }

    /// Replaces a mutable object using a caller-retained request nonce.
    ///
    /// This compatibility wrapper prepares canonical bytes and submits them.
    /// Durable mutation code uses the separate prepare/submit methods so the
    /// complete request is recorded before the service can linearize it.
    #[expect(
        clippy::too_many_arguments,
        reason = "a signed mutation binds its full context and durable request identity"
    )]
    pub async fn compare_and_swap_with_nonce(
        &self,
        operation: Operation,
        locator: Locator,
        expected_generation: u64,
        expected_manifest: Option<Digest>,
        payload: SealedObject,
        authorities: Option<Vec<ServerAuthority>>,
        signer: &SigningKey,
        grant: GrantId,
        requested_expiry: Timestamp,
        request_nonce: RequestNonce,
    ) -> Result<Accepted> {
        let prepared = self.prepare_compare_and_swap_with_nonce(
            operation,
            locator,
            expected_generation,
            expected_manifest,
            payload,
            authorities,
            signer,
            grant,
            requested_expiry,
            request_nonce,
        );
        self.submit_prepared_compare_and_swap(&prepared).await
    }

    /// Builds and signs the exact CAS request without sending it.
    #[expect(
        clippy::too_many_arguments,
        reason = "a signed mutation binds its full context and durable request identity"
    )]
    pub fn prepare_compare_and_swap_with_nonce(
        &self,
        operation: Operation,
        locator: Locator,
        expected_generation: u64,
        expected_manifest: Option<Digest>,
        payload: SealedObject,
        authorities: Option<Vec<ServerAuthority>>,
        signer: &SigningKey,
        grant: GrantId,
        requested_expiry: Timestamp,
        request_nonce: RequestNonce,
    ) -> PreparedCas {
        let body = fubix_proto::codec::Encode::to_canonical(&payload);
        let context = RequestContext {
            protocol_version: PROTOCOL_VERSION,
            operation,
            locator,
            expected_generation,
            request_nonce,
            body_hash: body_hash(&body),
            authority_set_hash: authority_set_hash(authorities.as_deref()),
            requested_expiry,
            grant_id: grant,
            key_epoch: payload.header.key_epoch,
            control_anchor: None,
            expected_manifest,
            object_kind: payload.header.kind,
        };
        let request = CasRequest {
            request: context.sign(signer),
            payload,
            authorities,
        };
        let canonical = request.to_canonical();
        PreparedCas { request, canonical }
    }

    /// Submits a prepared request without changing any signed byte.
    pub async fn submit_prepared_compare_and_swap(
        &self,
        prepared: &PreparedCas,
    ) -> Result<Accepted> {
        accepted(
            call_canonical(self.transport.as_ref(), endpoint::CAS, prepared.canonical()).await?,
        )
    }

    /// Submits a destructive operation.
    ///
    /// New retained-Drop Purge is rejected during preparation; Delete and exact
    /// replay of already-prepared operations remain separate supported paths.
    #[expect(
        clippy::too_many_arguments,
        reason = "a purge binds its full signed object, generation, manifest, grant, and signer context"
    )]
    pub async fn purge(
        &self,
        operation: Operation,
        locator: Locator,
        targets: Vec<Locator>,
        expected_generation: u64,
        expected_manifest: Digest,
        absolute_max_expiry: Timestamp,
        signer: &SigningKey,
        grant: GrantId,
    ) -> Result<DestructiveReceipt> {
        let prepared = self.prepare_destructive(
            operation,
            locator,
            targets,
            expected_generation,
            expected_manifest,
            absolute_max_expiry,
            signer,
            grant,
        )?;
        self.submit_prepared_destructive(&prepared).await
    }

    /// Constructs an exact signed destructive plan without transmitting it.
    ///
    /// New retained-Drop Purge is rejected before target normalization,
    /// randomness, signing, persistence, or transport.
    #[expect(
        clippy::too_many_arguments,
        reason = "the journal binds the complete destructive authorization context"
    )]
    pub fn prepare_destructive(
        &self,
        operation: Operation,
        locator: Locator,
        mut targets: Vec<Locator>,
        expected_generation: u64,
        expected_manifest: Digest,
        absolute_max_expiry: Timestamp,
        signer: &SigningKey,
        grant: GrantId,
    ) -> Result<PreparedDestructive> {
        if !matches!(operation, Operation::Purge | Operation::Delete) {
            return Err(ClientError::Verification(
                "unsupported destructive operation".into(),
            ));
        }
        if operation == Operation::Purge
            && !crate::retained_purge_guard::new_retained_drop_purge_allowed()
        {
            return Err(ClientError::Verification(
                crate::retained_purge_guard::RETAINED_DROP_PURGE_UNAVAILABLE.into(),
            ));
        }
        targets.sort_unstable();
        targets.dedup();
        targets.retain(|target| *target != locator);
        // Whole-Drop deletion is inventory-driven by the Head shard. Supplying
        // a client traversal would make an incomplete or corrupted local view
        // authoritative over what survives deletion.
        if operation == Operation::Delete {
            targets.clear();
        }
        let total_targets = u32::try_from(targets.len())
            .map_err(|_| ClientError::Verification("purge target set is too large".into()))?;
        let batch_count = u32::try_from(targets.len().div_ceil(MAX_PURGE_TARGETS))
            .map_err(|_| ClientError::Verification("purge has too many internal batches".into()))?;
        if total_targets > MAX_PURGE_TOTAL_TARGETS || batch_count > MAX_PURGE_BATCHES {
            return Err(ClientError::Verification(
                "purge target set exceeds the complete-plan bound".into(),
            ));
        }
        let manifest = PurgeManifest {
            operation_id: RequestNonce::random()?,
            target_set_hash: purge_target_set_hash(&targets),
            total_targets,
            batch_count,
        };

        if targets.is_empty() && operation == Operation::Purge {
            return Err(ClientError::Verification(
                "purge target set is empty".into(),
            ));
        }
        // The complete canonical plan is transmitted once. Batching is an
        // internal store concern after the signed begin command and anchor
        // freeze have committed; a client never defines continuation chunks.
        let requests = vec![Self::prepare_purge_request(
            operation,
            locator,
            expected_generation,
            expected_manifest,
            manifest,
            0,
            true,
            targets,
            signer,
            grant,
        )?];
        let begin = requests.first().ok_or_else(|| {
            ClientError::Verification("destructive operation has no begin command".into())
        })?;
        let receipt = DestructiveReceipt {
            operation,
            locator,
            expected_generation,
            expected_manifest,
            manifest,
            request_commitment: destructive_request_commitment(begin),
            absolute_max_expiry,
            target_count: total_targets,
            removed_count: 0,
            missing_count: 0,
            terminal_manifest: manifest.target_set_hash,
        };
        Ok(PreparedDestructive { requests, receipt })
    }

    /// Binds one exact signed snapshot cutover to a complete server-owned
    /// compaction plan. The cutover is never independently submitted as a CAS.
    pub fn prepare_compaction(
        &self,
        cutover: CasRequest,
        absolute_max_expiry: Timestamp,
        signer: &SigningKey,
        grant: GrantId,
    ) -> Result<PreparedDestructive> {
        let inner = cutover.request.context;
        if inner.operation != Operation::CompactHistory
            || inner.grant_id != grant
            || !cutover.request.verify(signer.verifying_key())
            || cutover.authorities.is_some()
        {
            return Err(ClientError::Verification(
                "invalid compaction cutover".into(),
            ));
        }
        let expected_manifest = inner.expected_manifest.ok_or(ClientError::Tampered)?;
        let manifest = PurgeManifest {
            operation_id: RequestNonce::random()?,
            target_set_hash: purge_target_set_hash(&[]),
            total_targets: 0,
            batch_count: 0,
        };
        let context = RequestContext {
            protocol_version: PROTOCOL_VERSION,
            operation: Operation::CompactHistory,
            locator: inner.locator,
            expected_generation: inner.expected_generation,
            request_nonce: RequestNonce::random()?,
            body_hash: body_hash(&compaction_body(&manifest, &cutover)),
            authority_set_hash: authority_set_hash(None),
            requested_expiry: Timestamp::EPOCH,
            grant_id: grant,
            key_epoch: 0,
            control_anchor: None,
            expected_manifest: Some(expected_manifest),
            object_kind: ObjectKind::Head,
        };
        let request = PurgeRequest {
            request: context.sign(signer),
            targets: Vec::new(),
            manifest,
            batch_index: 0,
            finalize: true,
            compaction: Some(Box::new(cutover)),
        };
        let receipt = DestructiveReceipt {
            operation: Operation::CompactHistory,
            locator: inner.locator,
            expected_generation: inner.expected_generation,
            expected_manifest,
            manifest,
            request_commitment: destructive_request_commitment(&request),
            absolute_max_expiry,
            target_count: 0,
            removed_count: 0,
            missing_count: 0,
            terminal_manifest: manifest.target_set_hash,
        };
        Ok(PreparedDestructive {
            requests: vec![request],
            receipt,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "a destructive begin command binds its full manifest"
    )]
    fn prepare_purge_request(
        operation: Operation,
        locator: Locator,
        expected_generation: u64,
        expected_manifest: Digest,
        manifest: PurgeManifest,
        batch_index: u32,
        finalize: bool,
        targets: Vec<Locator>,
        signer: &SigningKey,
        grant: GrantId,
    ) -> Result<PurgeRequest> {
        let context = RequestContext {
            protocol_version: PROTOCOL_VERSION,
            operation,
            locator,
            expected_generation,
            request_nonce: RequestNonce::random()?,
            body_hash: body_hash(&purge_body(&manifest, batch_index, finalize, &targets)),
            authority_set_hash: authority_set_hash(None),
            requested_expiry: Timestamp::EPOCH,
            grant_id: grant,
            key_epoch: 0,
            control_anchor: None,
            expected_manifest: Some(expected_manifest),
            object_kind: ObjectKind::Head,
        };
        Ok(PurgeRequest {
            compaction: None,
            request: context.sign(signer),
            targets,
            manifest,
            batch_index,
            finalize,
        })
    }

    /// Replays the exact prepared bytes and accepts only the exact terminal receipt.
    pub async fn submit_prepared_destructive(
        &self,
        prepared: &PreparedDestructive,
    ) -> Result<DestructiveReceipt> {
        let [request] = prepared.requests.as_slice() else {
            return Err(ClientError::Verification(
                "destructive operation must contain exactly one complete plan".into(),
            ));
        };
        let response = call_canonical(
            self.transport.as_ref(),
            endpoint::PURGE,
            &request.to_canonical(),
        )
        .await?;
        let receipt = match response {
            ResponseKind::Terminal(receipt) if receipt.matches_expected(&prepared.receipt) => {
                receipt
            }
            ResponseKind::Unavailable => return Err(ClientError::Unavailable),
            ResponseKind::Rejected(code) => return Err(ClientError::Refused(code)),
            other => return Err(unexpected(&other)),
        };
        // A single successful response can be the reply that was lost at the
        // original crash boundary. Re-submit the byte-identical begin command
        // and require the durable terminal record to answer it identically
        // before the client anchors completion.
        let confirmation = call_canonical(
            self.transport.as_ref(),
            endpoint::PURGE,
            &request.to_canonical(),
        )
        .await?;
        match confirmation {
            ResponseKind::Terminal(confirmed) if confirmed == receipt => Ok(receipt),
            ResponseKind::Unavailable => Err(ClientError::Unavailable),
            ResponseKind::Rejected(code) => Err(ClientError::Refused(code)),
            other => Err(unexpected(&other)),
        }
    }
}

/// Fully signed destructive plan prepared before any transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedDestructive {
    requests: Vec<PurgeRequest>,
    receipt: DestructiveReceipt,
}

impl PreparedDestructive {
    /// The one exact canonical signed complete-plan command.
    pub fn canonical_requests(&self) -> Vec<Vec<u8>> {
        self.requests.iter().map(Encode::to_canonical).collect()
    }

    /// Immutable identity fields expected in the authoritative terminal receipt.
    pub const fn expected_receipt(&self) -> DestructiveReceipt {
        self.receipt
    }

    /// Reconstructs a prepared plan after journal validation.
    pub(crate) fn from_verified(requests: Vec<PurgeRequest>, receipt: DestructiveReceipt) -> Self {
        Self { requests, receipt }
    }
}

/// What the service granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted {
    /// The generation now current.
    pub generation: u64,
    /// The expiry the service granted, after clamping to the immutable boundary.
    pub expiry: Timestamp,
    /// The immutable boundary established at creation.
    pub absolute_max_expiry: Timestamp,
}

fn accepted(response: ResponseKind) -> Result<Accepted> {
    match response {
        ResponseKind::Accepted {
            generation,
            expiry,
            absolute_max_expiry,
        } => Ok(Accepted {
            generation,
            expiry,
            absolute_max_expiry,
        }),
        ResponseKind::Unavailable => Err(ClientError::Unavailable),
        ResponseKind::Rejected(RejectionCode::Conflict) => Err(ClientError::Conflict),
        ResponseKind::Rejected(code) => Err(ClientError::Refused(code)),
        other => Err(unexpected(&other)),
    }
}

fn unexpected(response: &ResponseKind) -> ClientError {
    ClientError::Verification(format!(
        "the service returned an unexpected answer: {response:?}"
    ))
}

/// Solves an admission puzzle.
///
/// Natively this runs on a blocking thread: a puzzle at production difficulty is
/// a deployment-selected amount of BLAKE3 CPU work per attempt, and running it on an
/// async worker would stall every task sharing that thread. On the web there is
/// one thread and the host is expected to have called this from a worker.
#[cfg(not(target_family = "wasm"))]
async fn solve_admission(
    challenge: pow::Challenge,
    budget: u64,
) -> Result<(pow::Challenge, pow::Solution)> {
    tokio::task::spawn_blocking(move || {
        pow::solve(&challenge, budget).map(|solution| (challenge, solution))
    })
    .await
    .map_err(|_| ClientError::Verification("admission worker task failed".into()))?
    .ok_or(ClientError::AdmissionTooExpensive)
}

/// Solves an admission puzzle inline.
#[cfg(target_family = "wasm")]
fn solve_admission(
    challenge: pow::Challenge,
    budget: u64,
) -> Result<(pow::Challenge, pow::Solution)> {
    pow::solve(&challenge, budget)
        .map(|solution| (challenge, solution))
        .ok_or(ClientError::AdmissionTooExpensive)
}

/// The digest of a payload, as the request context binds it.
pub fn payload_digest(payload: &SealedObject) -> Digest {
    body_hash(&fubix_proto::codec::Encode::to_canonical(payload))
}
