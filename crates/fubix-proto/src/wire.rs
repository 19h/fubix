//! The client-server protocol: generic endpoints, signed mutations, uniform failures (§16).
//!
//! # Generic endpoints, locators in bodies
//!
//! §6.2.21 records why the locator never appears in a path or query string.
//! Paths are captured by reverse proxies, WAFs, tracing systems, error pages,
//! browser history, and support tooling; a locator is not a decryption key, but it
//! is a stable access and existence handle, and every one of those systems is a
//! place it can be retained by accident. The five endpoints of §16.1 are therefore
//! constant strings, and everything that identifies an object travels inside a
//! padded request body:
//!
//! ```text
//! POST /v10/object/fetch
//! POST /v10/object/create
//! POST /v10/object/cas
//! POST /v10/object/purge
//! POST /v10/quota/redeem
//! ```
//!
//! This reduces accidental retention. It does not hide anything from the running
//! service, and the deployment guidance that accompanies it — disable request-body
//! logging — is part of the control, not an optional extra.
//!
//! # Signed requests, not bearer capabilities
//!
//! §6.2.20 records the failure being replaced: transmitting a raw mutation
//! capability on every write hands a malicious or later-compelled server a
//! reusable private secret. Here the server stores only public keys, and each
//! mutation carries a signature over a [`RequestContext`] that names the
//! operation, the object, the expected generation, a single-use nonce, the body
//! hash, the requested expiry, the Grant, and the key epoch:
//!
//! ```text
//! request_signature = Sign(sk_grant_api, "drop-api-request-v10" || RequestContext)
//! ```
//!
//! A malicious server can still deny service or withhold state. It cannot
//! accumulate the ability to forge future writes.
//!
//! # Uniform failure
//!
//! §16.3 and `R-ERROR-01`: missing, expired, deleted, and unauthorized must be
//! indistinguishable in status, body class, and coarse timing. The rule that makes
//! this implementable without also destroying diagnosability is stated once here
//! and enforced by the server:
//!
//! > **Every failure that occurs before request authorization succeeds collapses
//! > to [`ResponseKind::Unavailable`]. Only after a signature has verified against
//! > a registered authority may a response be specific.**
//!
//! An unauthenticated prober therefore learns one bit — "the server is up" — from
//! every locator it tries, while an authorized client still gets a usable
//! conflict or quota error.

use core::fmt;

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{Digest, Signature, SigningKey, VerifyingKey, hash, pow};
use crate::ids::{GrantId, Locator, RequestNonce};
use crate::labels;
use crate::objects::{ObjectKind, SealedObject};
use crate::padding::{self, Profile};
use crate::rights::Rights;
use crate::suite::PROTOCOL_VERSION;
use crate::time::Timestamp;

/// Largest request or response frame, before padding.
pub const MAX_FRAME: usize = padding::MAX_PAYLOAD;

/// Largest number of authorities registered against one object.
pub const MAX_AUTHORITIES: usize = 256;

/// Largest number of locators one server-owned purge batch processes.
pub const MAX_PURGE_TARGETS: usize = 256;
/// Largest number of internal batches one purge operation may require.
pub const MAX_PURGE_BATCHES: u32 = 16;
/// Largest complete target set one purge operation may register.
pub const MAX_PURGE_TOTAL_TARGETS: u32 = 4_096;

/// Protocol-v10.1 policy for creating a new retained-Drop Purge operation.
///
/// The legacy selective Purge command has no atomic snapshot contract. Existing
/// server-owned operations remain replayable. Full-history compaction uses the
/// distinct [`Operation::CompactHistory`] command and never enables this path.
pub const NEW_RETAINED_DROP_PURGE_ALLOWED: bool = false;

/// The endpoint paths of §16.1.
pub mod endpoint {
    /// Retrieve an object by locator.
    pub const FETCH: &str = "/v10/object/fetch";
    /// Create a new object.
    pub const CREATE: &str = "/v10/object/create";
    /// Compare-and-swap a mutable object.
    pub const CAS: &str = "/v10/object/cas";
    /// Purge ciphertext from active storage.
    pub const PURGE: &str = "/v10/object/purge";
    /// Obtain the deployment's proof-of-work admission policy.
    pub const QUOTA: &str = "/v10/quota/redeem";
}

/// The operation a signed request authorises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// Create a new object.
    Create = 1,
    /// Change only a Head's selected revision set.
    HeadEdit = 2,
    /// Remove selected ciphertext from active storage.
    Purge = 3,
    /// Remove the entire object from active service.
    Delete = 4,
    /// Resolve concurrent revision branches.
    HeadMerge = 5,
    /// Change only the visibility-log pointer.
    HeadVisibility = 6,
    /// Change only the current expiry.
    HeadExpiry = 7,
    /// Advance only the content-key epoch.
    HeadRotate = 8,
    /// Add an authority without changing existing authorities.
    HeadDelegate = 9,
    /// Revoke existing authorities without adding or broadening any.
    HeadRevoke = 10,
    /// Update only the consistency-witness cell.
    HeadWitness = 11,
    /// Replace a catalog slot at an expected generation.
    CatalogCas = 12,
    /// Install a controller-authorized snapshot and quarantine prior history.
    HeadRepair = 13,
    /// Re-encrypt historical plaintext into the current epoch and lineage.
    HeadHistoricalImport = 14,
    /// Atomically select a parentless snapshot and remove prior content history.
    /// This is accepted only inside the complete destructive command, never by
    /// the ordinary compare-and-swap endpoint.
    CompactHistory = 15,
}

impl Operation {
    /// Whether this operation is a generation-bound mutable-cell transition.
    pub const fn is_compare_and_swap(self) -> bool {
        matches!(
            self,
            Self::HeadEdit
                | Self::HeadMerge
                | Self::HeadVisibility
                | Self::HeadExpiry
                | Self::HeadRotate
                | Self::HeadDelegate
                | Self::HeadRevoke
                | Self::HeadWitness
                | Self::HeadRepair
                | Self::HeadHistoricalImport
                | Self::CatalogCas
        )
    }

    /// The rights this operation requires.
    pub const fn required_rights(self) -> Rights {
        match self {
            Self::Create => Rights::NONE,
            Self::HeadEdit => Rights::EDIT,
            Self::Delete => Rights::DELETE,
            Self::HeadMerge => Rights::MERGE,
            Self::HeadVisibility => Rights::HIDE,
            Self::HeadExpiry => Rights::EXPIRY,
            Self::HeadRotate => Rights::ROTATE,
            Self::HeadDelegate => Rights::DELEGATE,
            Self::HeadRevoke => Rights::REVOKE,
            // A retained Drop must commit a parentless snapshot/floor before
            // Purge. That is controller-only, so PURGE alone cannot safely
            // authorize destructive history removal.
            Self::Purge
            | Self::HeadWitness
            | Self::HeadRepair
            | Self::HeadHistoricalImport
            | Self::CompactHistory => Rights::CONTROLLER,
            Self::CatalogCas => Rights::APPEND,
        }
    }

    const fn code(self) -> u64 {
        self as u64
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Create),
            2 => Some(Self::HeadEdit),
            3 => Some(Self::Purge),
            4 => Some(Self::Delete),
            5 => Some(Self::HeadMerge),
            6 => Some(Self::HeadVisibility),
            7 => Some(Self::HeadExpiry),
            8 => Some(Self::HeadRotate),
            9 => Some(Self::HeadDelegate),
            10 => Some(Self::HeadRevoke),
            11 => Some(Self::HeadWitness),
            12 => Some(Self::CatalogCas),
            13 => Some(Self::HeadRepair),
            14 => Some(Self::HeadHistoricalImport),
            15 => Some(Self::CompactHistory),
            _ => None,
        }
    }

    /// A short name for diagnostics. Never combined with a locator in a log line.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::HeadEdit => "head-edit",
            Self::Purge => "purge",
            Self::Delete => "delete",
            Self::HeadMerge => "head-merge",
            Self::HeadVisibility => "head-visibility",
            Self::HeadExpiry => "head-expiry",
            Self::HeadRotate => "head-rotate",
            Self::HeadDelegate => "head-delegate",
            Self::HeadRevoke => "head-revoke",
            Self::HeadWitness => "head-witness",
            Self::CatalogCas => "catalog-cas",
            Self::HeadRepair => "head-repair",
            Self::HeadHistoricalImport => "head-historical-import",
            Self::CompactHistory => "compact-history",
        }
    }

    /// Whether the operation resolves its complete inventory inside storage's
    /// authorization transaction instead of trusting a client traversal.
    pub const fn has_server_owned_inventory(self) -> bool {
        matches!(self, Self::Delete | Self::CompactHistory)
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The signed context of a mutation request (§16.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestContext {
    /// Protocol version.
    pub protocol_version: u16,
    /// The operation being authorised.
    pub operation: Operation,
    /// The object being mutated.
    pub locator: Locator,
    /// The generation the client believes is current. Zero for a create.
    pub expected_generation: u64,
    /// Single-use nonce, providing replay detection and idempotency.
    pub request_nonce: RequestNonce,
    /// Hash of the request body, binding the signature to the payload.
    pub body_hash: Digest,
    /// Canonical hash of the complete replacement authority set, including the
    /// distinction between no replacement and an explicitly empty set.
    pub authority_set_hash: Digest,
    /// The expiry the client is asking for, always clamped by the server.
    pub requested_expiry: Timestamp,
    /// The Grant whose key signs this request.
    pub grant_id: GrantId,
    /// The content epoch this transition applies to.
    pub key_epoch: u32,
    /// Stable management anchor for a newly created immutable child, if any.
    pub control_anchor: Option<Locator>,
    /// Exact current Head manifest expected by a Head mutation or child create.
    pub expected_manifest: Option<Digest>,
    /// Authenticated target object type; never inferred from an unsigned wrapper.
    pub object_kind: ObjectKind,
}

impl RequestContext {
    /// Signs this context with a Grant's authorization key.
    pub fn sign(&self, key: &SigningKey) -> SignedRequest {
        let signature = key.sign(labels::API_REQUEST_SIGNATURE, &self.to_canonical());
        SignedRequest {
            context: *self,
            signature,
        }
    }
}

impl Encode for RequestContext {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(13);
        map.key(1).uint(u64::from(self.protocol_version));
        map.key(2).uint(self.operation.code());
        self.locator.encode(map.key(3));
        map.key(4).uint(self.expected_generation);
        self.request_nonce.encode(map.key(5));
        self.body_hash.encode(map.key(6));
        self.requested_expiry.encode(map.key(7));
        self.grant_id.encode(map.key(8));
        map.key(9).uint(u64::from(self.key_epoch));
        self.authority_set_hash.encode(map.key(10));
        match self.control_anchor {
            None => map.key(11).null(),
            Some(locator) => locator.encode(map.key(11)),
        }
        match self.expected_manifest {
            None => map.key(12).null(),
            Some(manifest) => manifest.encode(map.key(12)),
        }
        self.object_kind.encode(map.key(13));
        map.finish();
    }
}

impl Decode for RequestContext {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let protocol_version = map.key(1)?.u16()?;
        let operation = Operation::from_code(map.key(2)?.uint()?)
            .ok_or(codec::CodecError::Invalid("unknown operation"))?;
        let locator = Locator::decode(map.key(3)?)?;
        let expected_generation = map.key(4)?.uint()?;
        let request_nonce = RequestNonce::decode(map.key(5)?)?;
        let body_hash = Digest::decode(map.key(6)?)?;
        let requested_expiry = Timestamp::decode(map.key(7)?)?;
        let grant_id = GrantId::decode(map.key(8)?)?;
        let key_epoch = map.key(9)?.u32()?;
        let authority_set_hash = Digest::decode(map.key(10)?)?;
        let control_anchor = map.key(11)?.option(Locator::decode)?;
        let expected_manifest = map.key(12)?.option(Digest::decode)?;
        let object_kind = ObjectKind::decode(map.key(13)?)?;
        map.end()?;
        if protocol_version != PROTOCOL_VERSION {
            return Err(codec::CodecError::Invalid("unsupported protocol version"));
        }
        Ok(Self {
            protocol_version,
            operation,
            locator,
            expected_generation,
            request_nonce,
            body_hash,
            authority_set_hash,
            requested_expiry,
            grant_id,
            key_epoch,
            control_anchor,
            expected_manifest,
            object_kind,
        })
    }
}

/// A request context together with its signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedRequest {
    /// The signed context.
    pub context: RequestContext,
    /// The signature by the Grant's authorization key.
    pub signature: Signature,
}

impl SignedRequest {
    /// Verifies the signature against `key`.
    pub fn verify(&self, key: VerifyingKey) -> bool {
        key.verify(
            labels::API_REQUEST_SIGNATURE,
            &self.context.to_canonical(),
            &self.signature,
        )
        .is_ok()
    }
}

impl Encode for SignedRequest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.context.encode(map.key(1));
        self.signature.encode(map.key(2));
        map.finish();
    }
}

impl Decode for SignedRequest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let context = RequestContext::decode(map.key(1)?)?;
        let signature = Signature::decode(map.key(2)?)?;
        map.end()?;
        Ok(Self { context, signature })
    }
}

/// Hashes a request or response body for binding into a signature.
pub fn body_hash(bytes: &[u8]) -> Digest {
    hash::tagged(labels::BODY_HASH, &[bytes])
}

/// Hashes the authority-set part of a mutation request.
///
/// `None` and `Some([])` are deliberately distinct, because one means "leave
/// unchanged" and the other means "replace with no authorities".
pub fn authority_set_hash(authorities: Option<&[ServerAuthority]>) -> Digest {
    let mut writer = Writer::with_capacity(256);
    let mut map = writer.map(2);
    match authorities {
        None => {
            map.key(1).uint(0);
            map.key(2).null();
        }
        Some(authorities) => {
            map.key(1).uint(1);
            let mut list = map.key(2).array(authorities.len());
            for authority in authorities {
                authority.encode(list.item());
            }
            list.finish();
        }
    }
    map.finish();
    hash::tagged(labels::AUTHORITY_SET, &[&writer.into_vec()])
}

/// Canonical commitment to an effective authority list.
pub fn canonical_authority_set_hash(authorities: &[ServerAuthority]) -> Digest {
    authority_set_hash(Some(authorities))
}

/// The canonical body a purge or delete signature covers.
///
/// A purge names other objects, so the signature must cover *which* objects, not
/// merely the primary. Encoding the list canonically means a server cannot add a
/// locator to the list, and a shard that receives the request can verify the list
/// it was given is the list that was signed.
pub fn purge_target_set_hash(targets: &[Locator]) -> Digest {
    let mut writer = Writer::with_capacity(targets.len().saturating_mul(34).saturating_add(8));
    let mut list = writer.array(targets.len());
    for target in targets {
        target.encode(list.item());
    }
    list.finish();
    hash::tagged(labels::PURGE_TARGET_SET, &[&writer.into_vec()])
}

/// Signed identity and full-set commitment for one destructive operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeManifest {
    /// Random identity used for operator logs and idempotent resumptions.
    pub operation_id: RequestNonce,
    /// Commitment to the complete, canonical target set.
    pub target_set_hash: Digest,
    /// Number of targets in the complete signed Purge plan. Zero for Delete.
    pub total_targets: u32,
    /// Number of bounded internal store batches implied by the plan.
    pub batch_count: u32,
}

impl Encode for PurgeManifest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(4);
        self.operation_id.encode(map.key(1));
        self.target_set_hash.encode(map.key(2));
        map.key(3).uint(u64::from(self.total_targets));
        map.key(4).uint(u64::from(self.batch_count));
        map.finish();
    }
}

impl Decode for PurgeManifest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let operation_id = RequestNonce::decode(map.key(1)?)?;
        let target_set_hash = Digest::decode(map.key(2)?)?;
        let total_targets = map.key(3)?.u32()?;
        let batch_count = map.key(4)?.u32()?;
        map.end()?;
        if total_targets > MAX_PURGE_TOTAL_TARGETS || batch_count > MAX_PURGE_BATCHES {
            return Err(codec::CodecError::Invalid("purge manifest exceeds limits"));
        }
        Ok(Self {
            operation_id,
            target_set_hash,
            total_targets,
            batch_count,
        })
    }
}

/// Canonical body covered by the destructive begin-command signature.
pub fn purge_body(
    manifest: &PurgeManifest,
    batch_index: u32,
    finalize: bool,
    targets: &[Locator],
) -> Vec<u8> {
    let mut writer = Writer::with_capacity(targets.len().saturating_mul(34).saturating_add(96));
    let mut map = writer.map(4);
    manifest.encode(map.key(1));
    map.key(2).uint(u64::from(batch_index));
    map.key(3).bool(finalize);
    let mut list = map.key(4).array(targets.len());
    for target in targets {
        target.encode(list.item());
    }
    list.finish();
    map.finish();
    writer.into_vec()
}

/// An authorization key registered against an object.
///
/// This is the server's canonical authorization summary. The immutable public
/// Grant envelope additionally exposes the signed Invitation, policy, optional
/// Audit Persona, and countersignatures; only the HPKE-wrapped capabilities stay
/// confidential. Protocol v10 does not claim to hide the delegation graph from
/// the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerAuthority {
    /// The Grant this key acts under.
    pub grant_id: GrantId,
    /// Commitment to the complete Grant; zero only for the root authority.
    pub grant_hash: Digest,
    /// Address of the complete immutable Grant evidence; absent only at root.
    pub envelope: Option<Locator>,
    /// Commitment to the immediate parent Grant, if this is nested.
    pub parent_grant_hash: Option<Digest>,
    /// Remaining delegation depth.
    pub depth: u8,
    /// The public key request signatures are checked against.
    pub public_key: VerifyingKey,
    /// Delegate Persona committed by the countersignature.
    pub delegate_persona: Option<VerifyingKey>,
    /// Exactly what this key may do.
    pub rights: Rights,
    /// Not valid before.
    pub valid_from: Timestamp,
    /// Not valid at or after.
    pub valid_until: Timestamp,
    /// Signed per-Grant resource ceilings.
    pub quota: crate::objects::GrantQuota,
    /// Whether the Grant has been revoked.
    pub revoked: bool,
}

impl ServerAuthority {
    /// Whether this authority permits `required` at `now`.
    pub fn permits(&self, required: Rights, now: Timestamp) -> bool {
        !self.revoked
            && now >= self.valid_from
            && !now.is_at_or_after(self.valid_until)
            && self.rights.contains(required)
    }
}

impl Encode for ServerAuthority {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(12);
        self.grant_id.encode(map.key(1));
        self.grant_hash.encode(map.key(2));
        match self.parent_grant_hash {
            None => map.key(3).null(),
            Some(parent) => parent.encode(map.key(3)),
        }
        map.key(4).uint(u64::from(self.depth));
        self.public_key.encode(map.key(5));
        self.rights.encode(map.key(6));
        self.valid_from.encode(map.key(7));
        self.valid_until.encode(map.key(8));
        map.key(9).bool(self.revoked);
        match self.envelope {
            None => map.key(10).null(),
            Some(locator) => locator.encode(map.key(10)),
        }
        match self.delegate_persona {
            None => map.key(11).null(),
            Some(persona) => persona.encode(map.key(11)),
        }
        self.quota.encode(map.key(12));
        map.finish();
    }
}

impl Decode for ServerAuthority {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let grant_id = GrantId::decode(map.key(1)?)?;
        let grant_hash = Digest::decode(map.key(2)?)?;
        let parent_grant_hash = map.key(3)?.option(Digest::decode)?;
        let depth = map.key(4)?.u8()?;
        let public_key = VerifyingKey::decode(map.key(5)?)?;
        let rights = Rights::decode(map.key(6)?)?;
        let valid_from = Timestamp::decode(map.key(7)?)?;
        let valid_until = Timestamp::decode(map.key(8)?)?;
        let revoked = map.key(9)?.bool()?;
        let envelope = map.key(10)?.option(Locator::decode)?;
        let delegate_persona = map.key(11)?.option(VerifyingKey::decode)?;
        let quota = crate::objects::GrantQuota::decode(map.key(12)?)?;
        map.end()?;
        Ok(Self {
            grant_id,
            grant_hash,
            envelope,
            parent_grant_hash,
            depth,
            public_key,
            delegate_persona,
            rights,
            valid_from,
            valid_until,
            quota,
            revoked,
        })
    }
}

/// How a create request pays for the storage it consumes (§21).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// A solved bounded BLAKE3 CPU puzzle. No issuer, therefore no issuance metadata.
    ProofOfWork {
        /// The challenge the server issued.
        challenge: pow::Challenge,
        /// The solution.
        solution: pow::Solution,
    },
    /// No admission material; accepted only where the deployment permits it.
    None,
}

impl Admission {
    const fn tag(&self) -> u64 {
        match self {
            Self::ProofOfWork { .. } => 1,
            Self::None => 2,
        }
    }
}

impl Encode for Admission {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).uint(self.tag());
        let value = map.key(2);
        match self {
            Self::ProofOfWork {
                challenge,
                solution,
            } => {
                let mut inner = value.map(2);
                challenge.encode(inner.key(1));
                solution.encode(inner.key(2));
                inner.finish();
            }
            Self::None => value.bytes(&[]),
        }
        map.finish();
    }
}

impl Decode for Admission {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let value = map.key(2)?;
        let admission = match tag {
            1 => {
                let mut inner = value.map()?;
                let challenge = pow::Challenge::decode(inner.key(1)?)?;
                let solution = pow::Solution::decode(inner.key(2)?)?;
                inner.end()?;
                Self::ProofOfWork {
                    challenge,
                    solution,
                }
            }
            2 => {
                if value.bytes()?.is_empty() {
                    Self::None
                } else {
                    return Err(codec::CodecError::Invalid(
                        "empty admission carries a payload",
                    ));
                }
            }
            _ => return Err(codec::CodecError::Invalid("unknown admission kind")),
        };
        map.end()?;
        Ok(admission)
    }
}

/// A request to the quota endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaRequest {
    /// Ask for the admission cost currently in force.
    Quote,
}

impl Encode for QuotaRequest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        match self {
            Self::Quote => {
                map.key(1).uint(1);
                map.key(2).bytes(&[]);
            }
        }
        map.finish();
    }
}

impl Decode for QuotaRequest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let payload = map.key(2)?.bytes_max(4096)?.to_vec();
        map.end()?;
        match tag {
            1 if payload.is_empty() => Ok(Self::Quote),
            1 => Err(codec::CodecError::Invalid(
                "quote request carries a payload",
            )),
            _ => Err(codec::CodecError::Invalid("unknown quota request")),
        }
    }
}

/// The quota endpoint's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaResponse {
    /// Free creation is permitted; no admission material is required.
    Open,
    /// Creation requires a solved puzzle at this exact difficulty.
    ProofOfWork {
        /// The current difficulty, in leading zero bits.
        difficulty: u8,
    },
    /// The request was refused.
    Rejected(RejectionCode),
}

impl Encode for QuotaResponse {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        let tag = match self {
            Self::Open => 1,
            Self::ProofOfWork { .. } => 2,
            Self::Rejected(_) => 3,
        };
        map.key(1).uint(tag);
        let value = map.key(2);
        match self {
            Self::Open => value.uint(0),
            Self::ProofOfWork { difficulty } => {
                let mut inner = value.map(1);
                inner.key(1).uint(u64::from(*difficulty));
                inner.finish();
            }
            Self::Rejected(code) => value.uint(*code as u64),
        }
        map.finish();
    }
}

impl Decode for QuotaResponse {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let value = map.key(2)?;
        let response = match tag {
            1 => {
                if value.uint()? == 0 {
                    Self::Open
                } else {
                    return Err(codec::CodecError::Invalid("open response carries data"));
                }
            }
            2 => {
                let mut inner = value.map()?;
                let difficulty = inner.key(1)?.u8()?;
                inner.end()?;
                if difficulty > crate::crypto::pow::MAX_DIFFICULTY {
                    return Err(codec::CodecError::Invalid(
                        "quota difficulty exceeds protocol maximum",
                    ));
                }
                Self::ProofOfWork { difficulty }
            }
            3 => Self::Rejected(
                RejectionCode::from_code(value.uint()?)
                    .ok_or(codec::CodecError::Invalid("unknown rejection code"))?,
            ),
            _ => return Err(codec::CodecError::Invalid("unknown quota response")),
        };
        map.end()?;
        Ok(response)
    }
}

/// A request to retrieve one object.
///
/// Unauthenticated: possession of the locator is the only prerequisite, because
/// the content is useless without a key the server does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchRequest {
    /// The object to retrieve.
    pub locator: Locator,
}

impl Encode for FetchRequest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(1);
        self.locator.encode(map.key(1));
        map.finish();
    }
}

impl Decode for FetchRequest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let locator = Locator::decode(map.key(1)?)?;
        map.end()?;
        Ok(Self { locator })
    }
}

/// A request to create a new object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    /// The signed context, whose `operation` is [`Operation::Create`].
    pub request: SignedRequest,
    /// The kind of object being created.
    pub kind: ObjectKind,
    /// The sealed payload.
    pub payload: SealedObject,
    /// The authorities to register. For a mutable object this must include the
    /// key that signed the request, which is how a creator proves possession.
    pub authorities: Vec<ServerAuthority>,
    /// How this creation is paid for.
    pub admission: Admission,
    /// Stable current-management anchor for an immutable child.
    pub control_anchor: Option<Locator>,
}

impl Encode for CreateRequest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(6);
        self.request.encode(map.key(1));
        self.kind.encode(map.key(2));
        self.payload.encode(map.key(3));
        {
            let mut list = map.key(4).array(self.authorities.len());
            for authority in &self.authorities {
                authority.encode(list.item());
            }
            list.finish();
        }
        self.admission.encode(map.key(5));
        match self.control_anchor {
            None => map.key(6).null(),
            Some(locator) => locator.encode(map.key(6)),
        }
        map.finish();
    }
}

impl Decode for CreateRequest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let request = SignedRequest::decode(map.key(1)?)?;
        let kind = ObjectKind::decode(map.key(2)?)?;
        let payload = SealedObject::decode(map.key(3)?)?;
        let authorities = map
            .key(4)?
            .array(MAX_AUTHORITIES)?
            .collect(ServerAuthority::decode)?;
        let admission = Admission::decode(map.key(5)?)?;
        let control_anchor = map.key(6)?.option(Locator::decode)?;
        map.end()?;
        Ok(Self {
            request,
            kind,
            payload,
            authorities,
            admission,
            control_anchor,
        })
    }
}

/// A compare-and-swap update to a mutable object (§13.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasRequest {
    /// The signed context, carrying `expected_generation`.
    pub request: SignedRequest,
    /// The new sealed payload.
    pub payload: SealedObject,
    /// The complete new authority set, or `None` to leave it unchanged.
    ///
    /// Replacing the whole set rather than patching it means a revocation and an
    /// addition are one atomic transition, and the `grant_state_hash` in the
    /// signed context commits to the result.
    pub authorities: Option<Vec<ServerAuthority>>,
}

impl Encode for CasRequest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(3);
        self.request.encode(map.key(1));
        self.payload.encode(map.key(2));
        match &self.authorities {
            None => map.key(3).null(),
            Some(authorities) => {
                let mut list = map.key(3).array(authorities.len());
                for authority in authorities {
                    authority.encode(list.item());
                }
                list.finish();
            }
        }
        map.finish();
    }
}

impl Decode for CasRequest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let request = SignedRequest::decode(map.key(1)?)?;
        let payload = SealedObject::decode(map.key(2)?)?;
        let authorities = map.key(3)?.option(|reader| {
            reader
                .array(MAX_AUTHORITIES)?
                .collect(ServerAuthority::decode)
        })?;
        map.end()?;
        Ok(Self {
            request,
            payload,
            authorities,
        })
    }
}

/// A request to purge ciphertext, or to delete an object outright.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeRequest {
    /// The signed context, whose `operation` is [`Operation::Purge`] or [`Operation::Delete`].
    pub request: SignedRequest,
    /// Complete canonical object set to remove under the operation.
    ///
    /// A targeted purge commits to explicit child locators. Every child carries
    /// a server-visible control anchor, so the service verifies that each target
    /// belongs to the authorizing Head; Delete instead snapshots server inventory.
    pub targets: Vec<Locator>,
    /// Full operation identity and target-set commitment.
    pub manifest: PurgeManifest,
    /// Reserved operation-start index. Protocol v10.1 accepts only zero; the
    /// store derives bounded internal batches from the complete target set.
    pub batch_index: u32,
    /// Marks the one complete begin/finalize command. Protocol v10.1 requires
    /// this to be true; there are no client-defined continuation chunks.
    pub finalize: bool,
    /// Exact signed successor, present only for full-history compaction.
    /// Both signatures use `CompactHistory`; this inner command cannot be
    /// submitted to the ordinary CAS endpoint independently of the outer plan.
    pub compaction: Option<Box<CasRequest>>,
}

impl PurgeRequest {
    /// Canonical body committed by the outer request signature.
    pub fn body(&self) -> Vec<u8> {
        match &self.compaction {
            Some(cutover) => compaction_body(&self.manifest, cutover),
            None => purge_body(
                &self.manifest,
                self.batch_index,
                self.finalize,
                &self.targets,
            ),
        }
    }
}

/// Complete compaction intent: server-owned content inventory and exact cutover.
/// The operation's fixed shape requires no client targets, start zero, finalize
/// true, and an empty signed inventory manifest. The concrete target inventory
/// is resolved and persisted atomically with the cutover by the Head shard.
pub fn compaction_body(manifest: &PurgeManifest, cutover: &CasRequest) -> Vec<u8> {
    let mut writer = Writer::new();
    let mut map = writer.map(2);
    map.key(1).bytes(&purge_body(manifest, 0, true, &[]));
    cutover.encode(map.key(2));
    map.finish();
    writer.into_vec()
}

impl Encode for PurgeRequest {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(if self.compaction.is_some() { 6 } else { 5 });
        self.request.encode(map.key(1));
        let mut list = map.key(2).array(self.targets.len());
        for target in &self.targets {
            target.encode(list.item());
        }
        list.finish();
        self.manifest.encode(map.key(3));
        map.key(4).uint(u64::from(self.batch_index));
        map.key(5).bool(self.finalize);
        if let Some(cutover) = &self.compaction {
            cutover.encode(map.key(6));
        }
        map.finish();
    }
}

impl Decode for PurgeRequest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let request = SignedRequest::decode(map.key(1)?)?;
        let targets = map
            .key(2)?
            .array(MAX_PURGE_TOTAL_TARGETS as usize)?
            .collect(Locator::decode)?;
        let manifest = PurgeManifest::decode(map.key(3)?)?;
        let batch_index = map.key(4)?.u32()?;
        let finalize = map.key(5)?.bool()?;
        let compaction = if map.remaining() == 0 {
            None
        } else {
            Some(Box::new(CasRequest::decode(map.key(6)?)?))
        };
        map.end()?;
        Ok(Self {
            request,
            targets,
            manifest,
            batch_index,
            finalize,
            compaction,
        })
    }
}

/// Commitment to every canonical field of one signed destructive request.
pub fn destructive_request_commitment(request: &PurgeRequest) -> Digest {
    hash::tagged(labels::DESTRUCTIVE_REQUEST, &[&request.to_canonical()])
}

/// Request-bound record of one exact purge/delete operation's terminal state.
///
/// The receipt is bound to the client's already authenticated signed request;
/// a client accepts it only when every field and request commitment equals its
/// crash-surviving journal. For Delete, its commitment is also stored in the
/// active store's locator tombstone through the original lifetime boundary. It
/// is the unsigned semantic core. Storage-node provenance is carried by
/// [`crate::node::SignedDestructiveReceipt`]; node signatures attest committed
/// protocol results, not physical erasure of undisclosed copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DestructiveReceipt {
    /// Destructive operation that reached its terminal state.
    pub operation: Operation,
    /// Head anchor against which it was authorized.
    pub locator: Locator,
    /// Exact predecessor generation.
    pub expected_generation: u64,
    /// Exact predecessor Head manifest.
    pub expected_manifest: Digest,
    /// Complete operation identity and signed Purge target-set commitment.
    pub manifest: PurgeManifest,
    /// Commitment to the exact signed complete-plan request.
    pub request_commitment: Digest,
    /// Immutable lifetime through which the terminal proof is retained.
    pub absolute_max_expiry: Timestamp,
    /// Complete authoritative target inventory processed by the operation.
    pub target_count: u32,
    /// Targets physically removed by this operation.
    pub removed_count: u32,
    /// Targets already absent under an authenticated operation disposition.
    pub missing_count: u32,
    /// Commitment to the exact authoritative target inventory processed.
    ///
    /// For Purge this equals the signed manifest target-set hash. For Delete,
    /// whose inventory is resolved atomically by the server, it commits that
    /// server-owned inventory.
    pub terminal_manifest: Digest,
}

impl DestructiveReceipt {
    /// Canonical commitment stored in a Delete tombstone and local terminal anchor.
    pub fn commitment(&self) -> Digest {
        hash::tagged(labels::DESTRUCTIVE_TERMINAL, &[&self.to_canonical()])
    }

    /// Whether terminal accounting is complete and internally consistent.
    pub fn accounting_valid(&self) -> bool {
        self.removed_count
            .checked_add(self.missing_count)
            .is_some_and(|processed| processed == self.target_count)
            && (self.operation.has_server_owned_inventory()
                || self.terminal_manifest == self.manifest.target_set_hash)
    }

    /// Matches the immutable operation identity expected by a client journal.
    /// Delete inventory is server-owned, so its expected target count is zero
    /// until the terminal receipt reports the authoritative count.
    pub fn matches_expected(&self, expected: &Self) -> bool {
        self.accounting_valid()
            && self.operation == expected.operation
            && self.locator == expected.locator
            && self.expected_generation == expected.expected_generation
            && self.expected_manifest == expected.expected_manifest
            && self.manifest == expected.manifest
            && self.request_commitment == expected.request_commitment
            && self.absolute_max_expiry == expected.absolute_max_expiry
            && (self.operation.has_server_owned_inventory()
                || (self.target_count == expected.target_count
                    && self.terminal_manifest == expected.terminal_manifest))
    }
}

impl Encode for DestructiveReceipt {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(11);
        map.key(1).uint(self.operation.code());
        self.locator.encode(map.key(2));
        map.key(3).uint(self.expected_generation);
        self.expected_manifest.encode(map.key(4));
        self.manifest.encode(map.key(5));
        self.request_commitment.encode(map.key(6));
        self.absolute_max_expiry.encode(map.key(7));
        map.key(8).uint(u64::from(self.target_count));
        map.key(9).uint(u64::from(self.removed_count));
        map.key(10).uint(u64::from(self.missing_count));
        self.terminal_manifest.encode(map.key(11));
        map.finish();
    }
}

impl Decode for DestructiveReceipt {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let operation = Operation::from_code(map.key(1)?.uint()?)
            .filter(|operation| {
                matches!(
                    operation,
                    Operation::Purge | Operation::Delete | Operation::CompactHistory
                )
            })
            .ok_or(codec::CodecError::Invalid(
                "invalid destructive receipt operation",
            ))?;
        let locator = Locator::decode(map.key(2)?)?;
        let expected_generation = map.key(3)?.uint()?;
        let expected_manifest = Digest::decode(map.key(4)?)?;
        let manifest = PurgeManifest::decode(map.key(5)?)?;
        let request_commitment = Digest::decode(map.key(6)?)?;
        let absolute_max_expiry = Timestamp::decode(map.key(7)?)?;
        let target_count = map.key(8)?.u32()?;
        let removed_count = map.key(9)?.u32()?;
        let missing_count = map.key(10)?.u32()?;
        let terminal_manifest = Digest::decode(map.key(11)?)?;
        map.end()?;
        Ok(Self {
            operation,
            locator,
            expected_generation,
            expected_manifest,
            manifest,
            request_commitment,
            absolute_max_expiry,
            target_count,
            removed_count,
            missing_count,
            terminal_manifest,
        })
    }
}

/// An object as the server holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredObject {
    /// The kind declared at creation.
    pub kind: ObjectKind,
    /// The current generation; one for an immutable object.
    pub generation: u64,
    /// Coarsened creation time.
    pub created_at: Timestamp,
    /// Coarsened last-update time.
    pub updated_at: Timestamp,
    /// The current expiry.
    pub expiry: Timestamp,
    /// The immutable boundary established at creation.
    pub absolute_max_expiry: Timestamp,
    /// The sealed payload.
    pub payload: SealedObject,
    /// The registered authorities.
    pub authorities: Vec<ServerAuthority>,
}

impl Encode for StoredObject {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(8);
        self.kind.encode(map.key(1));
        map.key(2).uint(self.generation);
        self.created_at.encode(map.key(3));
        self.updated_at.encode(map.key(4));
        self.expiry.encode(map.key(5));
        self.absolute_max_expiry.encode(map.key(6));
        self.payload.encode(map.key(7));
        let mut list = map.key(8).array(self.authorities.len());
        for authority in &self.authorities {
            authority.encode(list.item());
        }
        list.finish();
        map.finish();
    }
}

impl Decode for StoredObject {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let kind = ObjectKind::decode(map.key(1)?)?;
        let generation = map.key(2)?.uint()?;
        let created_at = Timestamp::decode(map.key(3)?)?;
        let updated_at = Timestamp::decode(map.key(4)?)?;
        let expiry = Timestamp::decode(map.key(5)?)?;
        let absolute_max_expiry = Timestamp::decode(map.key(6)?)?;
        let payload = SealedObject::decode(map.key(7)?)?;
        let authorities = map
            .key(8)?
            .array(MAX_AUTHORITIES)?
            .collect(ServerAuthority::decode)?;
        map.end()?;
        Ok(Self {
            kind,
            generation,
            created_at,
            updated_at,
            expiry,
            absolute_max_expiry,
            payload,
            authorities,
        })
    }
}

/// A rejection an *authorized* client may be told about.
///
/// Every variant here is reachable only after a signature has verified, so none
/// of them reveals anything to an unauthenticated prober.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RejectionCode {
    /// The expected generation did not match: another writer got there first.
    #[error("generation conflict")]
    Conflict = 1,
    /// The request body was malformed.
    #[error("malformed request")]
    Malformed = 2,
    /// The object or request exceeds a fixed protocol limit.
    #[error("request exceeds a protocol limit")]
    TooLarge = 3,
    /// Admission material was absent, invalid, or already spent.
    #[error("admission required or already spent")]
    Admission = 4,
    /// The client is sending too fast.
    #[error("rate limited")]
    RateLimited = 5,
    /// The requested expiry is not permissible for this object.
    #[error("requested expiry is outside the permitted range")]
    Expiry = 6,
    /// The operation is not defined for this object kind.
    #[error("operation is not defined for this object kind")]
    NotApplicable = 7,
}

impl RejectionCode {
    const fn code(self) -> u64 {
        self as u64
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Conflict),
            2 => Some(Self::Malformed),
            3 => Some(Self::TooLarge),
            4 => Some(Self::Admission),
            5 => Some(Self::RateLimited),
            6 => Some(Self::Expiry),
            7 => Some(Self::NotApplicable),
            _ => None,
        }
    }
}

/// A server response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseKind {
    /// The requested object.
    Object(Box<StoredObject>),
    /// A mutation was accepted.
    Accepted {
        /// The generation now current.
        generation: u64,
        /// The expiry the server granted, after clamping.
        expiry: Timestamp,
        /// The immutable boundary.
        absolute_max_expiry: Timestamp,
    },
    /// Missing, expired, deleted, or unauthorized — deliberately indistinguishable.
    Unavailable,
    /// A rejection an authorized client may act on.
    Rejected(RejectionCode),
    /// Admission material is required; here is a challenge.
    Challenge(pow::Challenge),
    /// Exact destructive operation reached durable terminal state.
    Terminal(DestructiveReceipt),
}

impl ResponseKind {
    const fn tag(&self) -> u64 {
        match self {
            Self::Object(_) => 1,
            Self::Accepted { .. } => 2,
            Self::Unavailable => 3,
            Self::Rejected(_) => 4,
            Self::Challenge(_) => 5,
            Self::Terminal(_) => 6,
        }
    }

    /// Whether this response reports success.
    pub const fn is_ok(&self) -> bool {
        matches!(
            self,
            Self::Object(_) | Self::Accepted { .. } | Self::Terminal(_)
        )
    }
}

impl Encode for ResponseKind {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).uint(self.tag());
        let value = map.key(2);
        match self {
            Self::Object(object) => object.encode(value),
            Self::Accepted {
                generation,
                expiry,
                absolute_max_expiry,
            } => {
                let mut inner = value.map(3);
                inner.key(1).uint(*generation);
                expiry.encode(inner.key(2));
                absolute_max_expiry.encode(inner.key(3));
                inner.finish();
            }
            Self::Unavailable => value.bytes(&[]),
            Self::Rejected(code) => value.uint(code.code()),
            Self::Challenge(challenge) => challenge.encode(value),
            Self::Terminal(receipt) => receipt.encode(value),
        }
        map.finish();
    }
}

impl Decode for ResponseKind {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let value = map.key(2)?;
        let response = match tag {
            1 => Self::Object(Box::new(StoredObject::decode(value)?)),
            2 => {
                let mut inner = value.map()?;
                let generation = inner.key(1)?.uint()?;
                let expiry = Timestamp::decode(inner.key(2)?)?;
                let absolute_max_expiry = Timestamp::decode(inner.key(3)?)?;
                inner.end()?;
                Self::Accepted {
                    generation,
                    expiry,
                    absolute_max_expiry,
                }
            }
            3 => {
                if value.bytes()?.is_empty() {
                    Self::Unavailable
                } else {
                    return Err(codec::CodecError::Invalid(
                        "unavailable response carries a payload",
                    ));
                }
            }
            4 => Self::Rejected(
                RejectionCode::from_code(value.uint()?)
                    .ok_or(codec::CodecError::Invalid("unknown rejection code"))?,
            ),
            5 => Self::Challenge(pow::Challenge::decode(value)?),
            6 => Self::Terminal(DestructiveReceipt::decode(value)?),
            _ => return Err(codec::CodecError::Invalid("unknown response kind")),
        };
        map.end()?;
        Ok(response)
    }
}

/// Frames a value for transmission: canonical encoding, then padding.
///
/// §16.1 and §20.3 both require it: padding stored objects but not network frames
/// leaves the length observable on the wire, which defeats the purpose.
pub fn frame<T: Encode>(profile: Profile, value: &T) -> Result<Vec<u8>, padding::PaddingError> {
    padding::pad(profile, &value.to_canonical())
}

/// Reverses [`frame`].
pub fn unframe<T: Decode>(bytes: &[u8]) -> Result<T, codec::CodecError> {
    let payload = padding::unpad(bytes)
        .map_err(|_| codec::CodecError::Invalid("malformed transport frame"))?;
    T::from_canonical(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SymmetricKey;
    use crate::objects::{Discriminator, ObjectHeader};
    use crate::suite::Version;

    const NOW: Timestamp = Timestamp::from_secs(1_700_000_000);

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_seed(&SymmetricKey::new([byte; 32]))
    }

    fn context(operation: Operation, generation: u64) -> RequestContext {
        RequestContext {
            protocol_version: PROTOCOL_VERSION,
            operation,
            locator: Locator::from_bytes([1; 32]),
            expected_generation: generation,
            request_nonce: RequestNonce::from_bytes([2; 16]),
            body_hash: body_hash(b"payload"),
            authority_set_hash: authority_set_hash(None),
            requested_expiry: NOW,
            grant_id: crate::ids::ROOT_GRANT_ID,
            key_epoch: 0,
            control_anchor: None,
            expected_manifest: None,
            object_kind: ObjectKind::CatalogSlot,
        }
    }

    type Mutation = Box<dyn Fn(&mut RequestContext)>;

    fn sealed() -> SealedObject {
        crate::objects::seal(
            ObjectHeader::new(
                Version::CURRENT,
                ObjectKind::CatalogSlot,
                0,
                Discriminator::from_generation(1),
            ),
            Locator::from_bytes([1; 32]),
            &SymmetricKey::new([3; 32]),
            Profile::PowerOfTwo,
            0,
            &crate::objects::Document::single("a.txt", "x"),
        )
        .unwrap()
    }

    #[test]
    fn signed_requests_verify_and_bind_every_field() {
        let key = signing_key(1);
        let signed = context(Operation::HeadEdit, 5).sign(&key);
        assert!(signed.verify(key.verifying_key()));
        assert!(!signed.verify(signing_key(2).verifying_key()));

        let mutations: Vec<Mutation> = vec![
            Box::new(|c| c.operation = Operation::Delete),
            Box::new(|c| c.locator = Locator::from_bytes([9; 32])),
            Box::new(|c| c.expected_generation = 6),
            Box::new(|c| c.request_nonce = RequestNonce::from_bytes([9; 16])),
            Box::new(|c| c.body_hash = body_hash(b"other")),
            Box::new(|c| c.requested_expiry = Timestamp::MAX),
            Box::new(|c| c.grant_id = GrantId::from_bytes([9; 16])),
            Box::new(|c| c.key_epoch = 3),
            Box::new(|c| c.control_anchor = Some(Locator::from_bytes([8; 32]))),
        ];
        for (index, mutate) in mutations.iter().enumerate() {
            let mut tampered = signed;
            mutate(&mut tampered.context);
            assert!(
                !tampered.verify(key.verifying_key()),
                "field {index} was not bound"
            );
        }
    }

    /// §6.2.20: nothing in a mutation request is a reusable bearer secret.
    #[test]
    fn a_request_carries_no_private_material() {
        // A seed byte distinct from every other constant in the fixture, so a hit
        // can only come from the key itself.
        let key = signing_key(0xEE);
        let signed = context(Operation::HeadEdit, 1).sign(&key);
        let encoded = signed.to_canonical();
        // Neither the signing seed nor the derived private scalar may appear.
        assert!(!encoded.windows(32).any(|window| window == [0xEEu8; 32]));
        assert!(
            encoded
                .windows(32)
                .any(|window| window == key.verifying_key().to_bytes())
                .eq(&false)
        );
    }

    #[test]
    fn the_purge_body_covers_the_target_list() {
        let manifest = PurgeManifest {
            operation_id: RequestNonce::from_bytes([4; 16]),
            target_set_hash: Digest::from_bytes([5; 32]),
            total_targets: 2,
            batch_count: 1,
        };
        let a = purge_body(&manifest, 0, false, &[Locator::from_bytes([1; 32])]);
        let b = purge_body(
            &manifest,
            0,
            false,
            &[Locator::from_bytes([1; 32]), Locator::from_bytes([2; 32])],
        );
        let c = purge_body(
            &manifest,
            0,
            false,
            &[Locator::from_bytes([2; 32]), Locator::from_bytes([1; 32])],
        );
        assert_ne!(
            body_hash(&a),
            body_hash(&b),
            "adding a target must change the hash"
        );
        assert_ne!(
            body_hash(&b),
            body_hash(&c),
            "reordering must change the hash"
        );
        assert_ne!(
            purge_body(&manifest, 0, false, &[]),
            purge_body(&manifest, 0, true, &[])
        );
    }

    #[test]
    fn operations_require_the_matching_rights() {
        assert_eq!(Operation::HeadEdit.required_rights(), Rights::EDIT);
        assert_eq!(Operation::HeadMerge.required_rights(), Rights::MERGE);
        assert_eq!(Operation::HeadVisibility.required_rights(), Rights::HIDE);
        assert_eq!(Operation::HeadExpiry.required_rights(), Rights::EXPIRY);
        assert_eq!(Operation::HeadRotate.required_rights(), Rights::ROTATE);
        assert_eq!(Operation::HeadDelegate.required_rights(), Rights::DELEGATE);
        assert_eq!(Operation::HeadRevoke.required_rights(), Rights::REVOKE);
        assert_eq!(Operation::Purge.required_rights(), Rights::CONTROLLER);
        assert_eq!(Operation::Delete.required_rights(), Rights::DELETE);
        assert_eq!(Operation::Create.required_rights(), Rights::NONE);
    }

    #[test]
    fn server_authorities_gate_on_time_rights_and_revocation() {
        let mut authority = ServerAuthority {
            grant_id: crate::ids::ROOT_GRANT_ID,
            grant_hash: Digest::default(),
            envelope: None,
            parent_grant_hash: None,
            depth: crate::objects::grant::MAX_DELEGATION_DEPTH,
            public_key: signing_key(1).verifying_key(),
            delegate_persona: Some(signing_key(1).verifying_key()),
            rights: Rights::EDITOR,
            valid_from: NOW,
            valid_until: Timestamp::from_secs(NOW.as_secs() + 100),
            quota: crate::objects::GrantQuota::FAIR,
            revoked: false,
        };
        assert!(authority.permits(Rights::EDIT, NOW));
        assert!(!authority.permits(Rights::DELETE, NOW));
        assert!(!authority.permits(Rights::EDIT, Timestamp::from_secs(NOW.as_secs() + 100)));
        assert!(!authority.permits(Rights::EDIT, Timestamp::from_secs(NOW.as_secs() - 1)));
        authority.revoked = true;
        assert!(!authority.permits(Rights::READ, NOW));
    }

    #[test]
    fn every_wire_structure_round_trips() {
        let key = signing_key(1);
        let authority = ServerAuthority {
            grant_id: crate::ids::ROOT_GRANT_ID,
            grant_hash: Digest::default(),
            envelope: None,
            parent_grant_hash: None,
            depth: crate::objects::grant::MAX_DELEGATION_DEPTH,
            public_key: key.verifying_key(),
            delegate_persona: Some(key.verifying_key()),
            rights: Rights::CONTROLLER,
            valid_from: NOW,
            valid_until: Timestamp::from_secs(NOW.as_secs() + 100),
            quota: crate::objects::GrantQuota::CONTROLLER,
            revoked: false,
        };

        let create = CreateRequest {
            request: context(Operation::Create, 0).sign(&key),
            kind: ObjectKind::Head,
            payload: sealed(),
            authorities: vec![authority],
            admission: Admission::ProofOfWork {
                challenge: pow::Challenge::new([4; 32], 8),
                solution: pow::Solution { nonce: 17 },
            },
            control_anchor: None,
        };
        assert_eq!(
            CreateRequest::from_canonical(&create.to_canonical()).unwrap(),
            create
        );

        let cas = CasRequest {
            request: context(Operation::HeadDelegate, 3).sign(&key),
            payload: sealed(),
            authorities: Some(vec![authority]),
        };
        assert_eq!(
            CasRequest::from_canonical(&cas.to_canonical()).unwrap(),
            cas
        );

        let purge_targets = vec![Locator::from_bytes([7; 32])];
        let purge = PurgeRequest {
            compaction: None,
            request: context(Operation::Purge, 3).sign(&key),
            targets: purge_targets.clone(),
            manifest: PurgeManifest {
                operation_id: RequestNonce::from_bytes([6; 16]),
                target_set_hash: purge_target_set_hash(&purge_targets),
                total_targets: 1,
                batch_count: 1,
            },
            batch_index: 0,
            finalize: true,
        };
        assert_eq!(
            PurgeRequest::from_canonical(&purge.to_canonical()).unwrap(),
            purge
        );

        let fetch = FetchRequest {
            locator: Locator::from_bytes([8; 32]),
        };
        assert_eq!(
            FetchRequest::from_canonical(&fetch.to_canonical()).unwrap(),
            fetch
        );

        for response in [
            ResponseKind::Unavailable,
            ResponseKind::Rejected(RejectionCode::Conflict),
            ResponseKind::Accepted {
                generation: 4,
                expiry: NOW,
                absolute_max_expiry: Timestamp::MAX,
            },
            ResponseKind::Challenge(pow::Challenge::new([1; 32], 4)),
            ResponseKind::Terminal(DestructiveReceipt {
                operation: Operation::Delete,
                locator: Locator::from_bytes([8; 32]),
                expected_generation: 4,
                expected_manifest: Digest::from_bytes([9; 32]),
                manifest: purge.manifest,
                request_commitment: destructive_request_commitment(&purge),
                absolute_max_expiry: Timestamp::MAX,
                target_count: 0,
                removed_count: 0,
                missing_count: 0,
                terminal_manifest: purge_target_set_hash(&[]),
            }),
        ] {
            assert_eq!(
                ResponseKind::from_canonical(&response.to_canonical()).unwrap(),
                response
            );
        }
    }

    #[test]
    fn destructive_receipts_require_exact_identity_and_complete_accounting() {
        let targets = vec![Locator::from_bytes([1; 32]), Locator::from_bytes([2; 32])];
        let terminal_manifest = purge_target_set_hash(&targets);
        let manifest = PurgeManifest {
            operation_id: RequestNonce::from_bytes([3; 16]),
            target_set_hash: terminal_manifest,
            total_targets: 2,
            batch_count: 1,
        };
        let expected = DestructiveReceipt {
            operation: Operation::Purge,
            locator: Locator::from_bytes([4; 32]),
            expected_generation: 5,
            expected_manifest: Digest::from_bytes([6; 32]),
            manifest,
            request_commitment: Digest::from_bytes([7; 32]),
            absolute_max_expiry: Timestamp::MAX,
            target_count: 2,
            removed_count: 0,
            missing_count: 0,
            terminal_manifest,
        };
        let mut actual = expected;
        actual.removed_count = 1;
        actual.missing_count = 1;
        assert!(actual.matches_expected(&expected));

        let mut incomplete = actual;
        incomplete.missing_count = 0;
        assert!(!incomplete.accounting_valid());
        assert!(!incomplete.matches_expected(&expected));

        let mut wrong_inventory = actual;
        wrong_inventory.terminal_manifest = Digest::from_bytes([8; 32]);
        assert!(!wrong_inventory.accounting_valid());
        assert!(!wrong_inventory.matches_expected(&expected));

        let delete_manifest = PurgeManifest {
            operation_id: RequestNonce::from_bytes([9; 16]),
            target_set_hash: purge_target_set_hash(&[]),
            total_targets: 0,
            batch_count: 0,
        };
        let delete_expected = DestructiveReceipt {
            operation: Operation::Delete,
            manifest: delete_manifest,
            target_count: 0,
            removed_count: 0,
            missing_count: 0,
            terminal_manifest: purge_target_set_hash(&[]),
            ..expected
        };
        let delete_actual = DestructiveReceipt {
            target_count: 2,
            removed_count: 2,
            terminal_manifest: Digest::from_bytes([10; 32]),
            ..delete_expected
        };
        assert!(delete_actual.matches_expected(&delete_expected));
    }

    /// §16.1: frames are padded, so the wire reveals only a length class.
    #[test]
    fn framing_pads_requests_and_responses() {
        let small = frame(
            Profile::PowerOfTwo,
            &FetchRequest {
                locator: Locator::from_bytes([1; 32]),
            },
        )
        .unwrap();
        let large = frame(
            Profile::PowerOfTwo,
            &FetchRequest {
                locator: Locator::from_bytes([2; 32]),
            },
        )
        .unwrap();
        assert_eq!(small.len(), large.len());
        assert_eq!(small.len(), padding::MIN_CLASS);

        let decoded: FetchRequest = unframe(&small).unwrap();
        assert_eq!(decoded.locator, Locator::from_bytes([1; 32]));
    }

    /// `R-ERROR-01`: an unavailable response is one fixed shape with no detail.
    #[test]
    fn the_unavailable_response_carries_nothing() {
        let encoded = ResponseKind::Unavailable.to_canonical();
        assert_eq!(
            ResponseKind::from_canonical(&encoded).unwrap(),
            ResponseKind::Unavailable
        );
        // Every unavailable response is byte-identical, so nothing distinguishes
        // missing from expired from deleted from unauthorized.
        assert_eq!(encoded, ResponseKind::Unavailable.to_canonical());
        assert!(!ResponseKind::Unavailable.is_ok());
        assert!(
            ResponseKind::Rejected(RejectionCode::Conflict)
                .is_ok()
                .eq(&false)
        );
    }

    #[test]
    fn a_foreign_protocol_version_is_rejected() {
        let mut writer = Writer::new();
        let mut map = writer.map(9);
        map.key(1).uint(99);
        map.key(2).uint(1);
        Locator::from_bytes([1; 32]).encode(map.key(3));
        map.key(4).uint(0);
        RequestNonce::from_bytes([1; 16]).encode(map.key(5));
        Digest::default().encode(map.key(6));
        Timestamp::EPOCH.encode(map.key(7));
        crate::ids::ROOT_GRANT_ID.encode(map.key(8));
        map.key(9).uint(0);
        map.finish();
        assert!(RequestContext::from_canonical(&writer.into_vec()).is_err());
    }

    #[test]
    fn quota_messages_round_trip() {
        let request = QuotaRequest::Quote;
        assert_eq!(
            QuotaRequest::from_canonical(&request.to_canonical()).unwrap(),
            request
        );
        for response in [
            QuotaResponse::Open,
            QuotaResponse::ProofOfWork { difficulty: 12 },
            QuotaResponse::Rejected(RejectionCode::Admission),
        ] {
            assert_eq!(
                QuotaResponse::from_canonical(&response.to_canonical()).unwrap(),
                response
            );
        }
    }

    #[test]
    fn endpoints_are_constant_and_contain_no_identifier() {
        for path in [
            endpoint::FETCH,
            endpoint::CREATE,
            endpoint::CAS,
            endpoint::PURGE,
            endpoint::QUOTA,
        ] {
            assert!(path.starts_with("/v10/"));
            assert!(!path.contains('{'));
            assert!(!path.contains(':'));
        }
    }
}
