//! Append-only visibility events (§13.4).
//!
//! §6.2.6 records the failure this replaces: hiding a revision by setting a flag
//! and emptying the body *inside* a mutable array destroys the evidence of what
//! was hidden, cannot distinguish legitimate hiding from history manipulation,
//! and — in the reviewed prototype — did not even advance the envelope revision
//! counter that the associated data depended on.
//!
//! Here, hiding appends. The revision object is never touched. A
//! [`VisibilityEvent`] names the revision it affects, says whether it is hidden or
//! restored, names the actor, and chains to the previous event. Replaying the
//! chain in order yields the current visibility of every revision, and the chain
//! itself is evidence of what happened and when it was claimed to have happened.
//!
//! Three operations must not be conflated, and §13.5 keeps them apart:
//!
//! * **Hide** — ordinary interfaces omit the revision. The ciphertext remains, and
//!   anyone with the key and a patched client still reads it. Cosmetic.
//! * **Future-key redaction** — later Grants do not receive prior epoch keys.
//!   Effective against *new* recipients only.
//! * **Purge** — the server removes the ciphertext from active storage. Effective
//!   against anyone who has not already fetched it.
//!
//! None of the three retracts what a reader already holds.

use core::fmt;

use crate::codec::{self, Decode, Encode, Reader, Writer};
use subtle::ConstantTimeEq as _;

use crate::crypto::{Digest, SigningKey, SymmetricKey, hash, kdf};
use crate::ids::{DropScope, EventId, GrantId, Locator};
use crate::labels;
use crate::suite::Version;
use crate::time::Timestamp;

use super::revision::{Attestation, AttributionMode, RevisionError};

/// Provenance of the timestamp carried by a visibility event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisibilityTimeSource {
    /// The actor supplied the value; it is not a service or witness timestamp.
    ClientAsserted = 1,
}

impl Encode for VisibilityTimeSource {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(*self as u64);
    }
}

impl Decode for VisibilityTimeSource {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        match reader.uint()? {
            1 => Ok(Self::ClientAsserted),
            _ => Err(codec::CodecError::Invalid("unknown visibility time source")),
        }
    }
}

/// Who a visibility change applies to.
///
/// A hidden revision is hidden from an ordinary interface, not from
/// cryptography. The audience says which interfaces are expected to honour it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Audience {
    /// Hidden in every interface, including the actor's own.
    Everyone = 1,
    /// Hidden for read-only viewers; still listed for editors and controllers,
    /// so that collaborators can see that something was hidden.
    Readers = 2,
}

impl Audience {
    const fn code(self) -> u64 {
        self as u64
    }

    const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Everyone),
            2 => Some(Self::Readers),
            _ => None,
        }
    }

    /// Whether a holder of the given rights should see the revision listed.
    pub const fn visible_to(self, is_editor: bool) -> bool {
        match self {
            Self::Everyone => false,
            Self::Readers => is_editor,
        }
    }
}

impl Encode for Audience {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(self.code());
    }
}

impl Decode for Audience {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        Self::from_code(reader.uint()?)
            .ok_or(codec::CodecError::Invalid("unknown visibility audience"))
    }
}

impl fmt::Display for Audience {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Everyone => "everyone",
            Self::Readers => "readers",
        })
    }
}

/// The signed body of a visibility event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilityBody {
    /// Protocol version and algorithm suite.
    pub version: Version,
    /// This event's identifier, which also derives its address.
    pub event_id: EventId,
    /// The revision whose visibility changes.
    pub target: Digest,
    /// `true` hides, `false` restores.
    pub hidden: bool,
    /// Who the change applies to.
    pub audience: Audience,
    /// The acting Persona.
    pub actor: crate::crypto::VerifyingKey,
    /// The Grant under whose authority the change was made.
    pub grant_id: GrantId,
    /// Opaque Drop scope, preventing cross-Drop event replay.
    pub scope: DropScope,
    /// Epoch whose key seals and, in group mode, authenticates this event.
    pub key_epoch: u32,
    /// Selection lineage reconstructed from the authoritative public envelope.
    pub selection_lineage: u64,
    /// Stable commitment to the exact Grant/Persona/rights tuple used.
    pub grant_commitment: Digest,
    /// Signed Head manifest current when this event child was authorized.
    pub parent_manifest: Digest,
    /// Generation of that parent Head.
    pub parent_generation: u64,
    /// The actor's own clock. Client-asserted, like every other client time.
    pub client_time: Timestamp,
    /// Explicit provenance for `client_time`.
    pub time_source: VisibilityTimeSource,
    /// The previous event in the chain, or `None` for the first.
    pub parent: Option<Digest>,
}

impl Encode for VisibilityBody {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(16);
        self.version.encode(map.key(1));
        self.event_id.encode(map.key(2));
        self.target.encode(map.key(3));
        map.key(4).bool(self.hidden);
        map.key(5).uint(self.audience.code());
        self.actor.encode(map.key(6));
        self.grant_id.encode(map.key(7));
        self.scope.encode(map.key(8));
        map.key(9).uint(u64::from(self.key_epoch));
        self.grant_commitment.encode(map.key(10));
        self.parent_manifest.encode(map.key(11));
        map.key(12).uint(self.parent_generation);
        self.client_time.encode(map.key(13));
        self.time_source.encode(map.key(14));
        match &self.parent {
            None => map.key(15).null(),
            Some(parent) => parent.encode(map.key(15)),
        }
        map.key(16).uint(self.selection_lineage);
        map.finish();
    }
}

impl Decode for VisibilityBody {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let event_id = EventId::decode(map.key(2)?)?;
        let target = Digest::decode(map.key(3)?)?;
        let hidden = map.key(4)?.bool()?;
        let audience = Audience::from_code(map.key(5)?.uint()?)
            .ok_or(codec::CodecError::Invalid("unknown visibility audience"))?;
        let actor = crate::crypto::VerifyingKey::decode(map.key(6)?)?;
        let grant_id = GrantId::decode(map.key(7)?)?;
        let scope = DropScope::decode(map.key(8)?)?;
        let key_epoch = map.key(9)?.u32()?;
        let grant_commitment = Digest::decode(map.key(10)?)?;
        let parent_manifest = Digest::decode(map.key(11)?)?;
        let parent_generation = map.key(12)?.uint()?;
        let client_time = Timestamp::decode(map.key(13)?)?;
        let time_source = VisibilityTimeSource::decode(map.key(14)?)?;
        let parent = map.key(15)?.option(Digest::decode)?;
        let selection_lineage = map.key(16)?.uint()?;
        map.end()?;
        if parent_manifest == Digest::default()
            || parent_generation == 0
            || grant_commitment == Digest::default()
        {
            return Err(codec::CodecError::Invalid(
                "visibility event has no authenticated Head context",
            ));
        }
        Ok(Self {
            version,
            event_id,
            target,
            hidden,
            audience,
            actor,
            grant_id,
            scope,
            key_epoch,
            selection_lineage,
            grant_commitment,
            parent_manifest,
            parent_generation,
            client_time,
            time_source,
            parent,
        })
    }
}

/// A complete, immutable visibility event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilityEvent {
    /// The signed body.
    pub body: VisibilityBody,
    /// The actor's authorship claim, in the Drop's attribution mode.
    pub attestation: Attestation,
}

impl VisibilityEvent {
    /// Signs an event in audit mode.
    pub fn sign(body: VisibilityBody, persona: &SigningKey) -> Self {
        let signature = persona.sign(labels::VISIBILITY_SIGNATURE, &body.to_canonical());
        Self {
            body,
            attestation: Attestation::PersonaSignature(signature),
        }
    }

    /// Tags an event in group-ambiguous mode under the content epoch key.
    pub fn tag_group(body: VisibilityBody, epoch_key: &SymmetricKey) -> Self {
        let tag = group_tag(&body, epoch_key);
        Self {
            body,
            attestation: Attestation::GroupTag(tag),
        }
    }

    /// Produces an unattributed event.
    pub fn unattributed(body: VisibilityBody) -> Self {
        Self {
            body,
            attestation: Attestation::None,
        }
    }

    /// The event hash, by which the next event references this one.
    pub fn hash(&self) -> Digest {
        super::ChildContext {
            anchor: Locator::from_bytes([0; 32]),
            scope: self.body.scope,
            head_manifest: self.body.parent_manifest,
            head_generation: self.body.parent_generation,
            grant_id: self.body.grant_id,
            grant_commitment: self.body.grant_commitment,
            semantic: Some(super::ChildSemantic::visibility(
                self.body.event_id,
                self.body.target,
                self.body.parent,
                self.body.key_epoch,
                self.body.selection_lineage,
            )),
        }
        .semantic_digest(self.body.version, super::ObjectKind::Visibility)
        .unwrap_or_default()
    }

    /// Verifies the attestation.
    pub fn verify(
        &self,
        expected: AttributionMode,
        epoch_key: Option<&SymmetricKey>,
    ) -> Result<(), RevisionError> {
        if self.attestation.mode() != expected {
            return Err(RevisionError::AttributionMismatch {
                expected,
                found: self.attestation.mode(),
            });
        }
        match &self.attestation {
            Attestation::PersonaSignature(signature) => self
                .body
                .actor
                .verify(
                    labels::VISIBILITY_SIGNATURE,
                    &self.body.to_canonical(),
                    signature,
                )
                .map_err(|_| RevisionError::BadSignature),
            Attestation::GroupTag(tag) => {
                let key = epoch_key.ok_or(RevisionError::MissingEpochKey)?;
                let expected_tag = group_tag(&self.body, key);
                if bool::from(tag.ct_eq(&expected_tag)) {
                    Ok(())
                } else {
                    Err(RevisionError::BadSignature)
                }
            }
            Attestation::None => Ok(()),
        }
    }

    /// Verifies attribution against the authenticated Grant state of the Drop.
    pub fn verify_authorized(
        &self,
        expected: AttributionMode,
        epoch_key: Option<&SymmetricKey>,
        scope: DropScope,
        grants: &[super::GrantRecord],
    ) -> Result<(), RevisionError> {
        self.verify(expected, epoch_key)?;
        if self.body.scope != scope || self.body.parent_generation == 0 {
            return Err(RevisionError::WrongHeadContext);
        }
        let grant = grants
            .iter()
            .find(|grant| {
                grant.grant_id == self.body.grant_id
                    && grant.attribution_commitment() == self.body.grant_commitment
            })
            .ok_or(RevisionError::UnknownGrant)?;
        let persona_matches =
            expected != AttributionMode::Audit || grant.delegate_persona == Some(self.body.actor);
        if !persona_matches || !grant.rights.contains(crate::rights::Rights::HIDE) {
            return Err(RevisionError::GrantAttributionMismatch);
        }
        Ok(())
    }
}

fn group_tag(body: &VisibilityBody, epoch_key: &SymmetricKey) -> [u8; 32] {
    let key = kdf::derive::<32>(epoch_key, &[labels::VISIBILITY_GROUP_ATTESTATION_KEY]);
    hash::tagged(
        labels::VISIBILITY_GROUP_ATTESTATION_HASH,
        &[key.expose_slice(), &body.to_canonical()],
    )
    .to_bytes()
}

impl Encode for VisibilityEvent {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        self.body.encode(map.key(1));
        self.attestation.encode(map.key(2));
        map.finish();
    }
}

impl Decode for VisibilityEvent {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let body = VisibilityBody::decode(map.key(1)?)?;
        let attestation = Attestation::decode(map.key(2)?)?;
        map.end()?;
        Ok(Self { body, attestation })
    }
}

/// Public semantic fields reconstructed from the authenticated object header.
#[derive(Clone, Copy)]
pub(crate) struct VisibilitySemanticFields {
    pub(crate) version: Version,
    pub(crate) event_id: EventId,
    pub(crate) target: Digest,
    pub(crate) grant_id: GrantId,
    pub(crate) scope: DropScope,
    pub(crate) key_epoch: u32,
    pub(crate) selection_lineage: u64,
    pub(crate) grant_commitment: Digest,
    pub(crate) parent_manifest: Digest,
    pub(crate) parent_generation: u64,
    pub(crate) parent: Option<Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VisibilityPrivate {
    hidden: bool,
    audience: Audience,
    actor: crate::crypto::VerifyingKey,
    client_time: Timestamp,
    time_source: VisibilityTimeSource,
    attestation: Attestation,
}

impl Encode for VisibilityPrivate {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(6);
        map.key(1).bool(self.hidden);
        self.audience.encode(map.key(2));
        self.actor.encode(map.key(3));
        self.client_time.encode(map.key(4));
        self.time_source.encode(map.key(5));
        self.attestation.encode(map.key(6));
        map.finish();
    }
}

impl Decode for VisibilityPrivate {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let hidden = map.key(1)?.bool()?;
        let audience = Audience::decode(map.key(2)?)?;
        let actor = crate::crypto::VerifyingKey::decode(map.key(3)?)?;
        let client_time = Timestamp::decode(map.key(4)?)?;
        let time_source = VisibilityTimeSource::decode(map.key(5)?)?;
        let attestation = Attestation::decode(map.key(6)?)?;
        map.end()?;
        Ok(Self {
            hidden,
            audience,
            actor,
            client_time,
            time_source,
            attestation,
        })
    }
}

impl VisibilityEvent {
    pub(crate) fn private_canonical(&self) -> Vec<u8> {
        VisibilityPrivate {
            hidden: self.body.hidden,
            audience: self.body.audience,
            actor: self.body.actor,
            client_time: self.body.client_time,
            time_source: self.body.time_source,
            attestation: self.attestation,
        }
        .to_canonical()
    }

    pub(crate) fn from_private_canonical(
        bytes: &[u8],
        semantic: VisibilitySemanticFields,
    ) -> codec::Result<Self> {
        let private = VisibilityPrivate::from_canonical(bytes)?;
        let body = VisibilityBody {
            version: semantic.version,
            event_id: semantic.event_id,
            target: semantic.target,
            hidden: private.hidden,
            audience: private.audience,
            actor: private.actor,
            grant_id: semantic.grant_id,
            scope: semantic.scope,
            key_epoch: semantic.key_epoch,
            selection_lineage: semantic.selection_lineage,
            grant_commitment: semantic.grant_commitment,
            parent_manifest: semantic.parent_manifest,
            parent_generation: semantic.parent_generation,
            client_time: private.client_time,
            time_source: private.time_source,
            parent: semantic.parent,
        };
        Ok(Self {
            body,
            attestation: private.attestation,
        })
    }
}

/// Replays a chain of visibility events into a current-state map.
///
/// The chain must be supplied in order, each event naming the previous one; a
/// break is an error rather than a silent skip, because a server that drops an
/// event from the middle is exactly the attack the chain exists to detect.
pub fn replay(
    events: &[VisibilityEvent],
) -> Result<std::collections::BTreeMap<Digest, Audience>, VisibilityError> {
    let mut hidden = std::collections::BTreeMap::new();
    let mut previous: Option<Digest> = None;
    for event in events {
        if event.body.parent != previous {
            return Err(VisibilityError::BrokenChain {
                event: event.body.event_id,
            });
        }
        if event.body.hidden {
            hidden.insert(event.body.target, event.body.audience);
        } else {
            hidden.remove(&event.body.target);
        }
        previous = Some(event.hash());
    }
    Ok(hidden)
}

/// A visibility chain is inconsistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VisibilityError {
    /// An event does not reference the previous event in the supplied sequence.
    #[error("visibility chain is broken at event {event}")]
    BrokenChain {
        /// The first event whose parent reference did not match.
        event: EventId,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SymmetricKey;

    fn persona(byte: u8) -> SigningKey {
        SigningKey::from_seed(&SymmetricKey::new([byte; 32]))
    }

    fn body(id: u8, target: u8, hidden: bool, parent: Option<Digest>) -> VisibilityBody {
        VisibilityBody {
            version: Version::CURRENT,
            event_id: EventId::from_bytes([id; 16]),
            target: Digest::from_bytes([target; 32]),
            hidden,
            audience: Audience::Everyone,
            actor: persona(1).verifying_key(),
            grant_id: crate::ids::ROOT_GRANT_ID,
            scope: DropScope::from_bytes([3; 16]),
            key_epoch: 0,
            selection_lineage: 0,
            grant_commitment: Digest::from_bytes([4; 32]),
            parent_manifest: Digest::from_bytes([5; 32]),
            parent_generation: 1,
            client_time: Timestamp::from_secs(1_700_000_000),
            time_source: VisibilityTimeSource::ClientAsserted,
            parent,
        }
    }

    #[test]
    fn events_round_trip_and_verify() {
        let event = VisibilityEvent::sign(body(1, 2, true, None), &persona(1));
        assert_eq!(
            VisibilityEvent::from_canonical(&event.to_canonical()).unwrap(),
            event
        );
        event.verify(AttributionMode::Audit, None).unwrap();
    }

    #[test]
    fn a_tampered_event_does_not_verify() {
        let mut event = VisibilityEvent::sign(body(1, 2, true, None), &persona(1));
        event.body.hidden = false;
        assert_eq!(
            event.verify(AttributionMode::Audit, None),
            Err(RevisionError::BadSignature)
        );
    }

    #[test]
    fn a_valid_visibility_signature_is_not_grant_authority() {
        let granted_persona = persona(1);
        let attacker_persona = persona(2);
        let grant = super::super::GrantRecord::root(
            persona(3).verifying_key(),
            granted_persona.verifying_key(),
            Timestamp::from_secs(1_800_000_000),
        );

        let mut valid_body = body(1, 2, true, None);
        valid_body.grant_commitment = grant.attribution_commitment();
        let valid = VisibilityEvent::sign(valid_body, &granted_persona);
        valid
            .verify_authorized(
                AttributionMode::Audit,
                None,
                DropScope::from_bytes([3; 16]),
                std::slice::from_ref(&grant),
            )
            .unwrap();

        let mut wrong_persona_body = body(2, 2, true, None);
        wrong_persona_body.actor = attacker_persona.verifying_key();
        wrong_persona_body.grant_commitment = grant.attribution_commitment();
        let wrong_persona = VisibilityEvent::sign(wrong_persona_body, &attacker_persona);
        assert_eq!(
            wrong_persona.verify_authorized(
                AttributionMode::Audit,
                None,
                DropScope::from_bytes([3; 16]),
                std::slice::from_ref(&grant),
            ),
            Err(RevisionError::GrantAttributionMismatch),
        );

        let mut wrong_grant_body = body(3, 2, true, None);
        wrong_grant_body.grant_commitment = Digest::from_bytes([0xA7; 32]);
        let wrong_grant = VisibilityEvent::sign(wrong_grant_body, &granted_persona);
        assert_eq!(
            wrong_grant.verify_authorized(
                AttributionMode::Audit,
                None,
                DropScope::from_bytes([3; 16]),
                &[grant],
            ),
            Err(RevisionError::UnknownGrant),
        );
    }

    #[test]
    fn group_tags_require_the_correct_epoch_key() {
        let epoch_key = SymmetricKey::new([7; 32]);
        let event = VisibilityEvent::tag_group(body(1, 2, true, None), &epoch_key);
        event
            .verify(AttributionMode::GroupAmbiguous, Some(&epoch_key))
            .unwrap();
        assert_eq!(
            event.verify(
                AttributionMode::GroupAmbiguous,
                Some(&SymmetricKey::new([8; 32]))
            ),
            Err(RevisionError::BadSignature)
        );
        assert_eq!(
            event.verify(AttributionMode::GroupAmbiguous, None),
            Err(RevisionError::MissingEpochKey)
        );
    }

    /// §13.4: hiding and restoring are appends, and both are recoverable.
    #[test]
    fn hide_then_restore_leaves_both_events_in_the_chain() {
        let key = persona(1);
        let hide = VisibilityEvent::sign(body(1, 9, true, None), &key);
        let restore = VisibilityEvent::sign(body(2, 9, false, Some(hide.hash())), &key);

        assert_eq!(replay(std::slice::from_ref(&hide)).unwrap().len(), 1);
        assert!(replay(&[hide.clone(), restore.clone()]).unwrap().is_empty());
        // Both events remain; nothing was rewritten.
        assert_ne!(hide.hash(), restore.hash());
        assert_eq!(restore.body.parent, Some(hide.hash()));
    }

    /// A server that drops an event from the middle must be detected.
    #[test]
    fn a_broken_chain_is_rejected() {
        let key = persona(1);
        let first = VisibilityEvent::sign(body(1, 9, true, None), &key);
        let second = VisibilityEvent::sign(body(2, 8, true, Some(first.hash())), &key);
        let third = VisibilityEvent::sign(body(3, 7, true, Some(second.hash())), &key);

        replay(&[first.clone(), second.clone(), third.clone()]).unwrap();
        assert!(matches!(
            replay(&[first, third]),
            Err(VisibilityError::BrokenChain { .. })
        ));
    }

    #[test]
    fn audiences_control_who_sees_a_hidden_revision_listed() {
        assert!(!Audience::Everyone.visible_to(true));
        assert!(!Audience::Everyone.visible_to(false));
        assert!(Audience::Readers.visible_to(true));
        assert!(!Audience::Readers.visible_to(false));
    }

    #[test]
    fn replay_records_the_audience_of_the_last_hide() {
        let key = persona(1);
        let mut first_body = body(1, 9, true, None);
        first_body.audience = Audience::Readers;
        let first = VisibilityEvent::sign(first_body, &key);
        let mut second_body = body(2, 9, true, Some(first.hash()));
        second_body.audience = Audience::Everyone;
        let second = VisibilityEvent::sign(second_body, &key);

        let state = replay(&[first, second]).unwrap();
        assert_eq!(
            state.get(&Digest::from_bytes([9; 32])),
            Some(&Audience::Everyone)
        );
    }

    #[test]
    fn an_unknown_audience_is_rejected_on_decode() {
        let mut writer = Writer::new();
        let mut map = writer.map(15);
        Version::CURRENT.encode(map.key(1));
        EventId::from_bytes([1; 16]).encode(map.key(2));
        Digest::from_bytes([2; 32]).encode(map.key(3));
        map.key(4).bool(true);
        map.key(5).uint(99);
        persona(1).verifying_key().encode(map.key(6));
        crate::ids::ROOT_GRANT_ID.encode(map.key(7));
        DropScope::from_bytes([3; 16]).encode(map.key(8));
        map.key(9).uint(0);
        Digest::from_bytes([4; 32]).encode(map.key(10));
        Digest::from_bytes([5; 32]).encode(map.key(11));
        map.key(12).uint(1);
        Timestamp::from_secs(0).encode(map.key(13));
        VisibilityTimeSource::ClientAsserted.encode(map.key(14));
        map.key(15).null();
        map.finish();
        assert!(VisibilityBody::from_canonical(&writer.into_vec()).is_err());
    }
}
