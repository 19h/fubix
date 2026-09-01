//! On-disk record formats.
//!
//! Records use the same deterministic canonical encoding as the protocol itself
//! ([`fubix_proto::codec`]). Reusing one codec everywhere means the on-disk
//! format has the same strictness guarantees as the wire format — no ambiguity,
//! no unknown-field tolerance, no non-canonical re-encoding — and it means there
//! is one encoder to review rather than two.

use fubix_proto::codec::{self, Decode, Encode, Reader, Writer};
use fubix_proto::crypto::Digest;
use fubix_proto::ids::{Locator, RequestNonce};
use fubix_proto::objects::ObjectKind;
use fubix_proto::objects::catalog::EPOCH_SECS;
use fubix_proto::time::{Duration, Lifetime, MAX_LIFETIME, Timestamp};
use fubix_proto::wire::{DestructiveReceipt, MAX_AUTHORITIES, RejectionCode, ServerAuthority};

use crate::command::IdempotencyNamespace;

/// Metadata for one stored object. The payload lives in a separate table so that
/// a metadata-only update — a revocation, an expiry change — does not rewrite
/// megabytes of ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRecord {
    /// The kind declared at creation. Immutable thereafter.
    pub kind: ObjectKind,
    /// The current generation.
    pub generation: u64,
    /// Coarsened creation time.
    pub created_at: Timestamp,
    /// Coarsened last-update time.
    pub updated_at: Timestamp,
    /// The current expiry.
    pub expiry: Timestamp,
    /// The immutable boundary established at creation.
    ///
    /// Stored explicitly *and* re-derived from `created_at` on every read, so a
    /// corrupted or tampered value cannot extend an object's life (see
    /// [`ObjectRecord::lifetime`]).
    pub absolute_max_expiry: Timestamp,
    /// The registered authorization keys.
    pub authorities: Vec<ServerAuthority>,
    /// Length of the stored payload, so size accounting does not need to load it.
    pub payload_len: u32,
    /// Stable current-management anchor for a child object.
    pub control_anchor: Option<fubix_proto::ids::Locator>,
    /// Number of revision/visibility objects selected into committed history.
    pub history_objects: u32,
    /// Unexpired revision/visibility reservations not yet selected by a Head CAS.
    pub pending_history_objects: u32,
    /// Persisted immutable children currently attributed to this Drop.
    pub child_objects: u32,
    /// Bytes in persisted immutable children.
    pub child_bytes: u64,
    /// Authorized but not yet persisted immutable children.
    pub pending_child_objects: u32,
    /// Bytes reserved by authorized but not yet persisted immutable children.
    pub pending_child_bytes: u64,
    /// Whether a durable Purge or Delete operation owns and freezes this Head.
    pub deleting: bool,
}

impl ObjectRecord {
    /// The immutable lifetime boundary, validated against the creation time.
    ///
    /// Returns `None` when the stored boundary does not equal
    /// `created_at + MAX_LIFETIME`, which can only happen through corruption or
    /// tampering. Callers treat that as "the object is unavailable" rather than
    /// trusting either value.
    pub fn lifetime(&self) -> Option<Lifetime> {
        let maximum = if self.kind == ObjectKind::CatalogSlot {
            MAX_LIFETIME.saturating_add(Duration::from_secs(EPOCH_SECS))
        } else {
            MAX_LIFETIME
        };
        Lifetime::restore_with_maximum(self.created_at, self.absolute_max_expiry, maximum)
    }

    /// Whether the object has expired at `now`.
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now.is_at_or_after(self.expiry)
    }

    /// The authority registered under `grant`, if any.
    pub fn authority(&self, grant: fubix_proto::ids::GrantId) -> Option<&ServerAuthority> {
        self.authorities
            .iter()
            .find(|authority| authority.grant_id == grant)
    }
}

impl Encode for ObjectRecord {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(16);
        self.kind.encode(map.key(1));
        map.key(2).uint(self.generation);
        self.created_at.encode(map.key(3));
        self.updated_at.encode(map.key(4));
        self.expiry.encode(map.key(5));
        self.absolute_max_expiry.encode(map.key(6));
        {
            let mut list = map.key(7).array(self.authorities.len());
            for authority in &self.authorities {
                authority.encode(list.item());
            }
            list.finish();
        }
        map.key(8).uint(u64::from(self.payload_len));
        match self.control_anchor {
            None => map.key(9).null(),
            Some(locator) => locator.encode(map.key(9)),
        }
        map.key(10).uint(u64::from(self.history_objects));
        map.key(11).uint(u64::from(self.pending_history_objects));
        map.key(12).uint(u64::from(self.child_objects));
        map.key(13).uint(self.child_bytes);
        map.key(14).uint(u64::from(self.pending_child_objects));
        map.key(15).uint(self.pending_child_bytes);
        map.key(16).bool(self.deleting);
        map.finish();
    }
}

impl Decode for ObjectRecord {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let kind = ObjectKind::decode(map.key(1)?)?;
        let generation = map.key(2)?.uint()?;
        let created_at = Timestamp::decode(map.key(3)?)?;
        let updated_at = Timestamp::decode(map.key(4)?)?;
        let expiry = Timestamp::decode(map.key(5)?)?;
        let absolute_max_expiry = Timestamp::decode(map.key(6)?)?;
        let authorities = map
            .key(7)?
            .array(MAX_AUTHORITIES)?
            .collect(ServerAuthority::decode)?;
        let payload_len = map.key(8)?.u32()?;
        let control_anchor = map.key(9)?.option(fubix_proto::ids::Locator::decode)?;
        let history_objects = map.key(10)?.u32()?;
        let pending_history_objects = map.key(11)?.u32()?;
        let child_objects = map.key(12)?.u32()?;
        let child_bytes = map.key(13)?.uint()?;
        let pending_child_objects = map.key(14)?.u32()?;
        let pending_child_bytes = map.key(15)?.uint()?;
        let deleting = map.key(16)?.bool()?;
        map.end()?;
        Ok(Self {
            kind,
            generation,
            created_at,
            updated_at,
            expiry,
            absolute_max_expiry,
            authorities,
            payload_len,
            control_anchor,
            history_objects,
            pending_history_objects,
            child_objects,
            child_bytes,
            pending_child_objects,
            pending_child_bytes,
            deleting,
        })
    }
}

/// A record that an object once existed at a locator.
///
/// §17: a tombstone prevents locator reuse until the original
/// `absolute_max_expiry`, so an old capability cannot revive a logically deleted
/// identifier under a fresh lifetime. Without it, "delete then recreate" would
/// reset the 180-day clock, which is the resurrection failure of §6.2.3 wearing
/// different clothes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tombstone {
    /// The boundary of the object that occupied this locator.
    pub absolute_max_expiry: Timestamp,
    /// When the object ceased to be available.
    pub buried_at: Timestamp,
    /// Why it ceased to be available.
    pub cause: Burial,
    /// The former object's management anchor, retained for idempotent purge accounting.
    pub control_anchor: Option<fubix_proto::ids::Locator>,
    /// Exact terminal Delete receipt commitment, present only on the Head tombstone.
    pub terminal_commitment: Option<Digest>,
}

/// Why an object was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Burial {
    /// Its expiry passed and the collector reclaimed it.
    Expired = 1,
    /// An authorized holder purged its ciphertext.
    Purged = 2,
    /// An authorized holder deleted it.
    Deleted = 3,
    /// Consistency repair found metadata whose payload was missing.
    Corrupt = 4,
}

impl Burial {
    const fn code(self) -> u64 {
        self as u64
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Expired),
            2 => Some(Self::Purged),
            3 => Some(Self::Deleted),
            4 => Some(Self::Corrupt),
            _ => None,
        }
    }

    /// A short name for metrics. Never combined with a locator.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Purged => "purged",
            Self::Deleted => "deleted",
            Self::Corrupt => "corrupt",
        }
    }
}

impl Encode for Tombstone {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(5);
        self.absolute_max_expiry.encode(map.key(1));
        self.buried_at.encode(map.key(2));
        map.key(3).uint(self.cause.code());
        match self.control_anchor {
            None => map.key(4).null(),
            Some(locator) => locator.encode(map.key(4)),
        }
        match self.terminal_commitment {
            None => map.key(5).null(),
            Some(commitment) => commitment.encode(map.key(5)),
        }
        map.finish();
    }
}

impl Decode for Tombstone {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let absolute_max_expiry = Timestamp::decode(map.key(1)?)?;
        let buried_at = Timestamp::decode(map.key(2)?)?;
        let cause = Burial::from_code(map.key(3)?.uint()?)
            .ok_or(codec::CodecError::Invalid("unknown burial cause"))?;
        let control_anchor = map.key(4)?.option(fubix_proto::ids::Locator::decode)?;
        let terminal_commitment = if map.remaining() == 0 {
            None
        } else {
            map.key(5)?.option(Digest::decode)?
        };
        map.end()?;
        Ok(Self {
            absolute_max_expiry,
            buried_at,
            cause,
            control_anchor,
            terminal_commitment,
        })
    }
}

/// The result of a mutation, as recorded against its request nonce.
///
/// A retried request replays this rather than re-executing, which makes every
/// mutation idempotent under network retry (§16.4). The alternative — rejecting
/// a repeated nonce — turns an ordinary timeout-and-retry into a permanently
/// failed write for a client that cannot tell whether the first attempt landed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The mutation was applied.
    Accepted {
        /// The generation now current.
        generation: u64,
        /// The expiry the server granted after clamping.
        expiry: Timestamp,
        /// The immutable boundary.
        absolute_max_expiry: Timestamp,
    },
    /// Missing, expired, deleted, or unauthorized — deliberately one outcome.
    Unavailable,
    /// A rejection an authorized client may act on.
    Rejected(RejectionCode),
    /// A destructive operation reached durable terminal state.
    Terminal(DestructiveReceipt),
}

impl Outcome {
    /// Whether the mutation changed stored state.
    pub const fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted { .. } | Self::Terminal(_))
    }

    const fn tag(&self) -> u64 {
        match self {
            Self::Accepted { .. } => 1,
            Self::Unavailable => 2,
            Self::Rejected(_) => 3,
            Self::Terminal(_) => 4,
        }
    }
}

impl From<Outcome> for fubix_proto::wire::ResponseKind {
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Accepted {
                generation,
                expiry,
                absolute_max_expiry,
            } => Self::Accepted {
                generation,
                expiry,
                absolute_max_expiry,
            },
            Outcome::Unavailable => Self::Unavailable,
            Outcome::Rejected(code) => Self::Rejected(code),
            Outcome::Terminal(receipt) => Self::Terminal(receipt),
        }
    }
}

impl Encode for Outcome {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).uint(self.tag());
        let value = map.key(2);
        match self {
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
            Self::Unavailable => value.uint(0),
            Self::Rejected(code) => value.uint(*code as u64),
            Self::Terminal(receipt) => receipt.encode(value),
        }
        map.finish();
    }
}

impl Decode for Outcome {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let value = map.key(2)?;
        let outcome = match tag {
            1 => {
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
            2 => {
                if value.uint()? == 0 {
                    Self::Unavailable
                } else {
                    return Err(codec::CodecError::Invalid(
                        "unavailable outcome carries data",
                    ));
                }
            }
            3 => Self::Rejected(rejection_from_code(value.uint()?)?),
            4 => Self::Terminal(DestructiveReceipt::decode(value)?),
            _ => return Err(codec::CodecError::Invalid("unknown outcome kind")),
        };
        map.end()?;
        Ok(outcome)
    }
}

fn rejection_from_code(code: u64) -> codec::Result<RejectionCode> {
    Ok(match code {
        1 => RejectionCode::Conflict,
        2 => RejectionCode::Malformed,
        3 => RejectionCode::TooLarge,
        4 => RejectionCode::Admission,
        5 => RejectionCode::RateLimited,
        6 => RejectionCode::Expiry,
        7 => RejectionCode::NotApplicable,
        _ => return Err(codec::CodecError::Invalid("unknown rejection code")),
    })
}

/// A recorded request outcome, retained until the nonce can no longer be replayed.
///
/// The response is replayable only when all fields match. The namespace keeps
/// the two phases of child creation distinct, while the complete 256-bit command
/// commitment prevents an accepted result from authorizing any changed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NonceRecord {
    /// Typed mutation phase whose effect this response represents.
    pub(crate) namespace: IdempotencyNamespace,
    /// Object scope of the mutation phase.
    pub(crate) locator: Locator,
    /// Caller-selected idempotency nonce, repeated for corruption detection.
    pub(crate) nonce: RequestNonce,
    /// Hash of the complete canonical external command.
    pub(crate) request_commitment: Digest,
    /// What the original request produced.
    pub(crate) outcome: Outcome,
    /// When this record may be reclaimed.
    pub(crate) expiry: Timestamp,
}

impl Encode for NonceRecord {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(6);
        map.key(1).uint(u64::from(self.namespace.code()));
        self.locator.encode(map.key(2));
        self.nonce.encode(map.key(3));
        self.request_commitment.encode(map.key(4));
        self.outcome.encode(map.key(5));
        self.expiry.encode(map.key(6));
        map.finish();
    }
}

impl Decode for NonceRecord {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let namespace = IdempotencyNamespace::from_code(map.key(1)?.u8()?)
            .ok_or(codec::CodecError::Invalid("unknown idempotency namespace"))?;
        let locator = Locator::decode(map.key(2)?)?;
        let nonce = RequestNonce::decode(map.key(3)?)?;
        let request_commitment = Digest::decode(map.key(4)?)?;
        let outcome = Outcome::decode(map.key(5)?)?;
        let expiry = Timestamp::decode(map.key(6)?)?;
        map.end()?;
        Ok(Self {
            namespace,
            locator,
            nonce,
            request_commitment,
            outcome,
            expiry,
        })
    }
}

/// Shard-local ownership of a caller nonce by one exact external command.
///
/// This secondary index ensures that changing the locator or operation namespace
/// does not turn a tuple-key miss into permission to reuse an existing nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NonceClaim {
    /// Complete canonical external command commitment.
    pub(crate) request_commitment: Digest,
    /// When this ownership claim may be reclaimed.
    pub(crate) expiry: Timestamp,
}

impl Encode for NonceClaim {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.request_commitment.encode(map.key(1));
        self.expiry.encode(map.key(2));
        map.finish();
    }
}

impl Decode for NonceClaim {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let request_commitment = Digest::decode(map.key(1)?)?;
        let expiry = Timestamp::decode(map.key(2)?)?;
        map.end()?;
        Ok(Self {
            request_commitment,
            expiry,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::crypto::{SigningKey, SymmetricKey};
    use fubix_proto::ids::ROOT_GRANT_ID;
    use fubix_proto::rights::Rights;
    use fubix_proto::time::MAX_LIFETIME;

    const CREATED: Timestamp = Timestamp::from_secs(1_700_000_000 - 1_700_000_000 % 3600);

    fn record() -> ObjectRecord {
        let key = SigningKey::from_seed(&SymmetricKey::new([1; 32])).verifying_key();
        ObjectRecord {
            kind: ObjectKind::Head,
            generation: 3,
            created_at: CREATED,
            updated_at: CREATED,
            expiry: CREATED.saturating_add(fubix_proto::time::Duration::from_days(30)),
            absolute_max_expiry: CREATED.saturating_add(MAX_LIFETIME),
            authorities: vec![ServerAuthority {
                grant_id: ROOT_GRANT_ID,
                grant_hash: fubix_proto::crypto::Digest::default(),
                envelope: None,
                parent_grant_hash: None,
                depth: fubix_proto::objects::grant::MAX_DELEGATION_DEPTH,
                public_key: key,
                delegate_persona: Some(key),
                rights: Rights::CONTROLLER,
                valid_from: CREATED,
                valid_until: CREATED.saturating_add(fubix_proto::time::Duration::from_days(30)),
                quota: fubix_proto::objects::GrantQuota::CONTROLLER,
                revoked: false,
            }],
            payload_len: 4096,
            control_anchor: None,
            history_objects: 0,
            pending_history_objects: 0,
            child_objects: 0,
            child_bytes: 0,
            pending_child_objects: 0,
            pending_child_bytes: 0,
            deleting: false,
        }
    }

    #[test]
    fn records_round_trip() {
        let record = record();
        assert_eq!(
            ObjectRecord::from_canonical(&record.to_canonical()).unwrap(),
            record
        );
    }

    /// `R-LIFE-01`: a tampered boundary must not be trusted.
    #[test]
    fn a_tampered_boundary_yields_no_lifetime() {
        let record = record();
        assert!(record.lifetime().is_some());

        let mut tampered = record.clone();
        tampered.absolute_max_expiry = tampered
            .absolute_max_expiry
            .saturating_add(fubix_proto::time::Duration::from_days(1));
        assert!(tampered.lifetime().is_none());
    }

    #[test]
    fn expiry_is_evaluated_at_the_boundary_instant() {
        let record = record();
        assert!(!record.is_expired(Timestamp::from_secs(record.expiry.as_secs() - 1)));
        assert!(record.is_expired(record.expiry));
        assert!(
            record.is_expired(
                record
                    .expiry
                    .saturating_add(fubix_proto::time::Duration::from_secs(1))
            )
        );
    }

    #[test]
    fn tombstones_and_outcomes_round_trip() {
        for cause in [Burial::Expired, Burial::Purged, Burial::Deleted] {
            let tombstone = Tombstone {
                absolute_max_expiry: CREATED.saturating_add(MAX_LIFETIME),
                buried_at: CREATED,
                cause,
                control_anchor: None,
                terminal_commitment: None,
            };
            assert_eq!(
                Tombstone::from_canonical(&tombstone.to_canonical()).unwrap(),
                tombstone
            );
        }

        for outcome in [
            Outcome::Accepted {
                generation: 4,
                expiry: CREATED,
                absolute_max_expiry: CREATED,
            },
            Outcome::Unavailable,
            Outcome::Rejected(RejectionCode::Conflict),
        ] {
            assert_eq!(
                Outcome::from_canonical(&outcome.to_canonical()).unwrap(),
                outcome
            );
            let record = NonceRecord {
                namespace: IdempotencyNamespace::Create,
                locator: Locator::from_bytes([7; 32]),
                nonce: RequestNonce::from_bytes([8; 16]),
                request_commitment: Digest::from_bytes([9; 32]),
                outcome,
                expiry: CREATED,
            };
            assert_eq!(
                NonceRecord::from_canonical(&record.to_canonical()).unwrap(),
                record
            );
            let claim = NonceClaim {
                request_commitment: record.request_commitment,
                expiry: CREATED,
            };
            assert_eq!(
                NonceClaim::from_canonical(&claim.to_canonical()).unwrap(),
                claim
            );
        }
    }

    #[test]
    fn outcomes_map_onto_wire_responses() {
        use fubix_proto::wire::ResponseKind;
        assert_eq!(
            ResponseKind::from(Outcome::Unavailable),
            ResponseKind::Unavailable
        );
        assert_eq!(
            ResponseKind::from(Outcome::Rejected(RejectionCode::Conflict)),
            ResponseKind::Rejected(RejectionCode::Conflict)
        );
        assert!(
            Outcome::Accepted {
                generation: 1,
                expiry: CREATED,
                absolute_max_expiry: CREATED
            }
            .is_accepted()
        );
        assert!(!Outcome::Unavailable.is_accepted());
    }
}
