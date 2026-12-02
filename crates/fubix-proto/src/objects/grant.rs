//! Grants: invitation, offer, countersigned acceptance, and revocation (§15).
//!
//! The reviewed prototype's delegation had four independent breaks, and each one
//! is answered here by a specific field or check:
//!
//! | Failure | §  | Answer |
//! |---|---|---|
//! | Anyone could encrypt a grant and claim any sender | 6.2.10 | [`Invitation`] is signed by the delegate's invitation key; the offer is signed by the grantor's installed API authority |
//! | A read grant omitted the key, so it granted nothing | 6.2.11 | [`WrappedCapabilities`] always carries locator and epoch material, and the offer cannot be built without it |
//! | `edit` and `own` conferred identical authority | 6.2.12 | [`crate::rights::Rights`], enforced separately by client and server |
//! | "Countersign" was a product word with no cryptography behind it | 6.2.13 | [`GrantAcceptance`] carries the delegate's signature over the offer hash, and [`Grant`] is not complete without it |
//!
//! # The delegate holds its own authorization key
//!
//! The invitation carries the delegate's *public* authorization key. The grantor
//! registers that key with the server and never learns the private half, so a
//! Grant creates authority for the delegate without creating a copy of it for
//! anyone else. This is why [`WrappedCapabilities`] contains content material
//! and the public genesis-authority trust anchor, but no authorization secret.
//!
//! # HPKE base mode, deliberately
//!
//! The offer is sealed with RFC 9180 base mode rather than an authenticated mode.
//! `mode_auth` would place a stable sender key identifier in the encapsulation,
//! which is precisely the persistent cross-Drop contact identity that §6.2.14
//! rejects. Sender attribution lives inside the sealed object, where only the
//! recipient sees it.
//!
//! # What revocation can and cannot do (§15.6)
//!
//! Revoking a Grant prevents future authorized writes, future delegation, and
//! receipt of future content epochs. It cannot erase prior plaintext, prior
//! screenshots, prior exports, or a key the delegate already copied.

use core::fmt;
use std::collections::BTreeMap;

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{
    Digest, Secret, Signature, SigningKey, SymmetricKey, VerifyingKey, hash, hpke, kdf,
};
use crate::ids::{DropScope, GrantId, InvitationId};
use crate::keys::{AuthoritySeed, LocatorKey};
use crate::labels;
use crate::rights::Rights;
use crate::suite::{Suite, Version};
use crate::time::{MAX_LIFETIME, Timestamp};

use super::revision::AttributionMode;

/// Largest delegation depth the protocol permits.
pub const MAX_DELEGATION_DEPTH: u8 = 8;
/// Largest number of epoch keys one Grant may convey.
pub const MAX_GRANT_EPOCHS: usize = 64;
/// Largest number of Grants recorded against one Drop.
pub const MAX_GRANTS: usize = 256;
/// Largest note attached to an invitation, in bytes.
pub const MAX_NOTE_LEN: usize = 256;

/// Controller-selected resource ceilings for one Grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantQuota {
    /// All live and pending immutable child objects.
    pub child_objects: u32,
    /// All live and pending immutable child bytes.
    pub child_bytes: u64,
    /// Revision and visibility objects.
    pub history_objects: u32,
    /// Attachment ciphertext bytes.
    pub attachment_bytes: u64,
    /// Grant-envelope objects.
    pub grant_objects: u32,
    /// Head-authorization proof objects.
    pub authorization_objects: u32,
}

impl GrantQuota {
    /// Fair default: one delegate cannot consume the Drop-wide capacity.
    pub const FAIR: Self = Self {
        child_objects: 512,
        child_bytes: 32 * 1024 * 1024,
        history_objects: 256,
        attachment_bytes: 24 * 1024 * 1024,
        grant_objects: 32,
        authorization_objects: 256,
    };

    /// Root authority ceilings; Drop-wide controller reserves remain separate.
    pub const CONTROLLER: Self = Self {
        child_objects: 4_096,
        child_bytes: 256 * 1024 * 1024,
        history_objects: 4_096,
        attachment_bytes: 256 * 1024 * 1024,
        grant_objects: 256,
        authorization_objects: 4_096,
    };

    /// Whether every class budget is non-zero and contained by the total.
    pub const fn is_valid(self) -> bool {
        self.child_objects > 0
            && self.child_objects <= Self::CONTROLLER.child_objects
            && self.child_bytes > 0
            && self.child_bytes <= Self::CONTROLLER.child_bytes
            && self.history_objects > 0
            && self.history_objects <= self.child_objects
            && self.attachment_bytes > 0
            && self.attachment_bytes <= self.child_bytes
            && self.grant_objects > 0
            && self.grant_objects <= self.child_objects
            && self.authorization_objects > 0
            && self.authorization_objects <= self.child_objects
    }

    /// Whether `child` stays within every resource ceiling of this Grant.
    pub const fn attenuates_to(self, child: Self) -> bool {
        child.child_objects <= self.child_objects
            && child.child_bytes <= self.child_bytes
            && child.history_objects <= self.history_objects
            && child.attachment_bytes <= self.attachment_bytes
            && child.grant_objects <= self.grant_objects
            && child.authorization_objects <= self.authorization_objects
    }
}

impl Encode for GrantQuota {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(6);
        map.key(1).uint(u64::from(self.child_objects));
        map.key(2).uint(self.child_bytes);
        map.key(3).uint(u64::from(self.history_objects));
        map.key(4).uint(self.attachment_bytes);
        map.key(5).uint(u64::from(self.grant_objects));
        map.key(6).uint(u64::from(self.authorization_objects));
        map.finish();
    }
}

impl Decode for GrantQuota {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let quota = Self {
            child_objects: map.key(1)?.u32()?,
            child_bytes: map.key(2)?.uint()?,
            history_objects: map.key(3)?.u32()?,
            attachment_bytes: map.key(4)?.uint()?,
            grant_objects: map.key(5)?.u32()?,
            authorization_objects: map.key(6)?.u32()?,
        };
        map.end()?;
        if !quota.is_valid() {
            return Err(codec::CodecError::Invalid("invalid Grant resource quota"));
        }
        Ok(quota)
    }
}

/// What a Grant covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetScope {
    /// One Drop, named by its scope nonce.
    Drop(DropScope),
}

impl TargetScope {
    const fn tag(self) -> u64 {
        match self {
            Self::Drop(_) => 1,
        }
    }
}

impl fmt::Display for TargetScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Drop(scope) => write!(f, "drop {}", scope.short()),
        }
    }
}

impl Encode for TargetScope {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).uint(self.tag());
        let value = map.key(2);
        match self {
            Self::Drop(scope) => scope.encode(value),
        }
        map.finish();
    }
}

impl Decode for TargetScope {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let value = map.key(2)?;
        let scope = match tag {
            1 => Self::Drop(DropScope::decode(value)?),
            _ => return Err(codec::CodecError::Invalid("unknown grant target scope")),
        };
        map.end()?;
        Ok(scope)
    }
}

/// A one-time invitation created by the prospective delegate (§15.1).
///
/// The delegate generates both keys, publishes the public halves, and signs the
/// whole structure with the authorization key. The signature is what stops a
/// third party from minting an invitation that names someone else's
/// authorization key and thereby steering a Grant at them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    /// Protocol version and algorithm suite.
    pub version: Version,
    /// Identifier, unique to this invitation.
    pub invitation_id: InvitationId,
    /// HPKE public key the offer is sealed to.
    pub hpke_public_key: hpke::PublicKey,
    /// The delegate's server authorization public key.
    pub api_public_key: VerifyingKey,
    /// The rights the delegate is asking for. Advisory: the grantor decides.
    pub requested_rights: Rights,
    /// After this instant the invitation must not be used.
    pub expiry: Timestamp,
    /// A short public note shown to the grantor. Invitation tokens are encoded,
    /// not encrypted; callers must never place a secret here.
    pub note: String,
    /// The delegate's signature over every field above.
    pub signature: Signature,
}

impl Invitation {
    /// Creates and signs an invitation.
    pub fn create(
        version: Version,
        invitation_id: InvitationId,
        hpke_public_key: hpke::PublicKey,
        api_key: &AuthoritySeed,
        requested_rights: Rights,
        expiry: Timestamp,
        note: impl Into<String>,
    ) -> Self {
        let mut invitation = Self {
            version,
            invitation_id,
            hpke_public_key,
            api_public_key: api_key.public(),
            requested_rights: requested_rights.normalize(),
            expiry,
            note: note.into(),
            signature: Signature::from_bytes([0u8; 64]),
        };
        invitation.signature = api_key
            .signing_key()
            .sign(labels::INVITATION_SIGNATURE, &invitation.signing_bytes());
        invitation
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut writer = Writer::with_capacity(256);
        let mut map = writer.map(7);
        self.version.encode(map.key(1));
        self.invitation_id.encode(map.key(2));
        self.hpke_public_key.encode(map.key(3));
        self.api_public_key.encode(map.key(4));
        self.requested_rights.encode(map.key(5));
        self.expiry.encode(map.key(6));
        map.key(7).text(&self.note);
        map.finish();
        writer.into_vec()
    }

    /// Verifies that the delegate holds the authorization key it advertises.
    pub fn verify(&self, now: Timestamp) -> Result<(), GrantError> {
        self.api_public_key
            .verify(
                labels::INVITATION_SIGNATURE,
                &self.signing_bytes(),
                &self.signature,
            )
            .map_err(|_| GrantError::BadSignature)?;
        if now.is_at_or_after(self.expiry) {
            return Err(GrantError::Expired);
        }
        if self.hpke_public_key.kem() != self.version.suite.kem() {
            return Err(GrantError::SuiteMismatch);
        }
        Ok(())
    }

    /// Commitment to the complete canonical signed Invitation.
    pub fn hash(&self) -> Digest {
        hash::tagged(labels::INVITATION_HASH, &[&self.to_canonical()])
    }

    /// Derives the deterministic invitation keypair from a Shelf's device root.
    ///
    /// Deterministic derivation means an invitation issued before a device wipe
    /// is still openable after recovery, instead of stranding an in-flight Grant.
    pub fn derive_keys(
        device_root: &SymmetricKey,
        invitation_id: InvitationId,
        suite: Suite,
    ) -> (hpke::PrivateKey, hpke::PublicKey, AuthoritySeed) {
        let ikm = kdf::derive::<64>(
            device_root,
            &[labels::INVITATION_KEY_SEED, invitation_id.as_bytes()],
        );
        let bytes = ikm.expose();
        let (kem_ikm, api_seed) = bytes.split_at(32);
        let (private, public) = hpke::derive_keypair(suite.kem(), kem_ikm);
        let mut seed = [0u8; 32];
        seed.copy_from_slice(api_seed);
        (
            private,
            public,
            AuthoritySeed::from_secret(Secret::new(seed)),
        )
    }
}

impl Encode for Invitation {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(8);
        self.version.encode(map.key(1));
        self.invitation_id.encode(map.key(2));
        self.hpke_public_key.encode(map.key(3));
        self.api_public_key.encode(map.key(4));
        self.requested_rights.encode(map.key(5));
        self.expiry.encode(map.key(6));
        map.key(7).text(&self.note);
        self.signature.encode(map.key(8));
        map.finish();
    }
}

impl Decode for Invitation {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let invitation_id = InvitationId::decode(map.key(2)?)?;
        let hpke_public_key = hpke::PublicKey::decode(map.key(3)?)?;
        let api_public_key = VerifyingKey::decode(map.key(4)?)?;
        let requested_rights = Rights::decode(map.key(5)?)?;
        let expiry = Timestamp::decode(map.key(6)?)?;
        let note = map.key(7)?.text_max(MAX_NOTE_LEN)?.to_owned();
        let signature = Signature::decode(map.key(8)?)?;
        map.end()?;
        Ok(Self {
            version,
            invitation_id,
            hpke_public_key,
            api_public_key,
            requested_rights,
            expiry,
            note,
            signature,
        })
    }
}

/// The content material a Grant conveys, sealed to the invitation key.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedCapabilities {
    /// The Drop scope, so the delegate can reproduce Sigils and addresses.
    pub scope: DropScope,
    /// Creator authority that must sign the generation-one Head. This trust
    /// anchor survives every delegation and prevents a writer/server coalition
    /// from replacing the Drop with a new self-consistent authority root.
    pub genesis_authority: VerifyingKey,
    /// Address derivation for the Drop's objects.
    pub locator_key: LocatorKey,
    /// The content epochs this delegate may decrypt.
    ///
    /// An explicit set rather than a root, so a delegate added after a rotation
    /// receives no prior epoch (§13.5). There is no derivation from these keys to
    /// any other epoch.
    pub epochs: BTreeMap<u32, SymmetricKey>,
    /// The attribution mode the Drop operates in, so the delegate does not sign
    /// where the Drop expects a tag, or vice versa.
    pub attribution: AttributionMode,
}

impl fmt::Debug for WrappedCapabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedCapabilities")
            .field("scope", &self.scope)
            .field("genesis_authority", &self.genesis_authority)
            .field("epochs", &self.epochs.keys().collect::<Vec<_>>())
            .field("attribution", &self.attribution)
            .finish_non_exhaustive()
    }
}

impl Encode for WrappedCapabilities {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(5);
        self.scope.encode(map.key(1));
        map.key(2).bytes(self.locator_key.expose());
        {
            let mut list = map.key(3).array(self.epochs.len());
            for (epoch, key) in &self.epochs {
                let mut entry = list.item().map(2);
                entry.key(1).uint(u64::from(*epoch));
                entry.key(2).bytes(key.expose());
                entry.finish();
            }
            list.finish();
        }
        map.key(4).uint(u64::from(self.attribution.code()));
        self.genesis_authority.encode(map.key(5));
        map.finish();
    }
}

impl Decode for WrappedCapabilities {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let scope = DropScope::decode(map.key(1)?)?;
        let locator_key = LocatorKey::from_secret(Secret::new(map.key(2)?.byte_array::<32>()?));
        let entries = map.key(3)?.array(MAX_GRANT_EPOCHS)?.collect(|item| {
            let mut entry = item.map()?;
            let epoch = entry.key(1)?.u32()?;
            let key = Secret::new(entry.key(2)?.byte_array::<32>()?);
            entry.end()?;
            Ok((epoch, key))
        })?;
        if entries.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
            return Err(codec::CodecError::Invalid(
                "epoch keys must be strictly ascending",
            ));
        }
        let attribution = AttributionMode::from_code(map.key(4)?.u16()?)
            .ok_or(codec::CodecError::Invalid("unknown attribution mode"))?;
        let genesis_authority = VerifyingKey::decode(map.key(5)?)?;
        map.end()?;
        Ok(Self {
            scope,
            genesis_authority,
            locator_key,
            epochs: entries.into_iter().collect(),
            attribution,
        })
    }
}

/// A Grant offer, before the delegate has accepted it (§15.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantOffer {
    /// Protocol version and algorithm suite.
    pub version: Version,
    /// Identifier, and the handle through which this Grant is revoked.
    pub grant_id: GrantId,
    /// What the Grant covers.
    pub target: TargetScope,
    /// Exactly what the delegate may do.
    pub rights: Rights,
    /// Not valid before this instant.
    pub valid_from: Timestamp,
    /// Not valid at or after this instant. Never beyond the Drop's own expiry.
    pub valid_until: Timestamp,
    /// How many further levels of delegation this Grant permits.
    pub max_delegation_depth: u8,
    /// Signed per-Grant resource and operation-class ceilings.
    pub quota: GrantQuota,
    /// Complete signed one-time Invitation this offer answers.
    pub invitation: Invitation,
    /// API authority that signed this offer. It is independent of content
    /// attribution and must equal the currently installed parent authority.
    pub grantor_api_public_key: VerifyingKey,
    /// Grantor-asserted issuance time, checked against the Invitation lifetime.
    pub issued_at: Timestamp,
    /// The parent Grant in the delegation chain, if any.
    pub parent_grant_hash: Option<Digest>,
    /// The content epoch current when the offer was made.
    pub content_key_epoch: u32,
    /// Attribution mode of the target Drop, cross-checked after HPKE opening.
    pub attribution: AttributionMode,
    /// Content material, sealed to the invitation's HPKE key.
    pub wrapped_capabilities: hpke::Sealed,
}

impl GrantOffer {
    /// Seals `capabilities` to `invitation` and builds the offer.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        version: Version,
        grant_id: GrantId,
        target: TargetScope,
        rights: Rights,
        valid_from: Timestamp,
        valid_until: Timestamp,
        max_delegation_depth: u8,
        quota: GrantQuota,
        invitation: &Invitation,
        grantor_api_public_key: VerifyingKey,
        issued_at: Timestamp,
        parent_grant_hash: Option<Digest>,
        content_key_epoch: u32,
        capabilities: &WrappedCapabilities,
    ) -> Result<Self, GrantError> {
        let rights = rights.normalize();
        invitation.verify(issued_at)?;
        if version != invitation.version
            || invitation.expiry > issued_at.saturating_add(MAX_LIFETIME)
            || target != TargetScope::Drop(capabilities.scope)
            || valid_until <= valid_from
            || issued_at.is_at_or_after(valid_until)
            || (rights.contains(Rights::READ)
                && !capabilities.epochs.contains_key(&content_key_epoch))
            || !quota.is_valid()
            || capabilities
                .epochs
                .keys()
                .any(|epoch| *epoch > content_key_epoch)
        {
            return Err(GrantError::PolicyMismatch);
        }
        let aad = offer_associated_data(grant_id, target, rights, invitation.hash());
        let encoded_capabilities = zeroize::Zeroizing::new(capabilities.to_canonical());
        let wrapped = hpke::seal(
            &invitation.hpke_public_key,
            labels::GRANT_HPKE_INFO,
            &aad,
            &encoded_capabilities,
        )
        .map_err(|_| GrantError::Sealing)?;
        Ok(Self {
            version,
            grant_id,
            target,
            rights,
            valid_from,
            valid_until,
            max_delegation_depth: max_delegation_depth.min(MAX_DELEGATION_DEPTH),
            quota,
            invitation: invitation.clone(),
            grantor_api_public_key,
            issued_at,
            parent_grant_hash,
            content_key_epoch,
            attribution: capabilities.attribution,
            wrapped_capabilities: wrapped,
        })
    }

    /// Opens the wrapped capabilities with the invitation's private key.
    pub fn unwrap_capabilities(
        &self,
        invitation_key: &hpke::PrivateKey,
    ) -> Result<WrappedCapabilities, GrantError> {
        let aad = offer_associated_data(
            self.grant_id,
            self.target,
            self.rights,
            self.invitation.hash(),
        );
        let plaintext = zeroize::Zeroizing::new(
            hpke::open(
                invitation_key,
                &self.wrapped_capabilities,
                labels::GRANT_HPKE_INFO,
                &aad,
            )
            .map_err(|_| GrantError::Sealing)?,
        );
        let capabilities =
            WrappedCapabilities::from_canonical(&plaintext).map_err(|_| GrantError::Malformed)?;
        if self.target != TargetScope::Drop(capabilities.scope)
            || self.attribution != capabilities.attribution
            || (self.rights.contains(Rights::READ)
                && !capabilities.epochs.contains_key(&self.content_key_epoch))
            || capabilities
                .epochs
                .keys()
                .any(|epoch| *epoch > self.content_key_epoch)
        {
            return Err(GrantError::PolicyMismatch);
        }
        Ok(capabilities)
    }

    /// The offer hash, which the acceptance signs.
    pub fn hash(&self) -> Digest {
        hash::tagged(labels::GRANT_OFFER_HASH, &[&self.to_canonical()])
    }
}

/// Associated data binding the sealed capabilities to the offer's policy fields.
///
/// Without this, a hostile grantor could seal one set of keys and advertise a
/// different rights bitmap, or replay a capability envelope under a new grant id.
fn offer_associated_data(
    grant_id: GrantId,
    target: TargetScope,
    rights: Rights,
    invitation_hash: Digest,
) -> Vec<u8> {
    let mut writer = Writer::with_capacity(96);
    let mut map = writer.map(4);
    grant_id.encode(map.key(1));
    target.encode(map.key(2));
    rights.encode(map.key(3));
    invitation_hash.encode(map.key(4));
    map.finish();
    writer.into_vec()
}

impl Encode for GrantOffer {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(14);
        self.version.encode(map.key(1));
        self.grant_id.encode(map.key(2));
        self.target.encode(map.key(3));
        self.rights.encode(map.key(4));
        self.valid_from.encode(map.key(5));
        self.valid_until.encode(map.key(6));
        map.key(7).uint(u64::from(self.max_delegation_depth));
        self.invitation.encode(map.key(8));
        self.grantor_api_public_key.encode(map.key(9));
        {
            let mut inner = map.key(10).map(2);
            match &self.parent_grant_hash {
                None => inner.key(1).null(),
                Some(parent) => parent.encode(inner.key(1)),
            }
            inner.key(2).uint(u64::from(self.content_key_epoch));
            inner.finish();
        }
        self.wrapped_capabilities.encode(map.key(11));
        map.key(12).uint(u64::from(self.attribution.code()));
        self.issued_at.encode(map.key(13));
        self.quota.encode(map.key(14));
        map.finish();
    }
}

impl Decode for GrantOffer {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let grant_id = GrantId::decode(map.key(2)?)?;
        let target = TargetScope::decode(map.key(3)?)?;
        let rights = Rights::decode(map.key(4)?)?;
        let valid_from = Timestamp::decode(map.key(5)?)?;
        let valid_until = Timestamp::decode(map.key(6)?)?;
        let max_delegation_depth = map.key(7)?.u8()?;
        let invitation = Invitation::decode(map.key(8)?)?;
        let grantor_api_public_key = VerifyingKey::decode(map.key(9)?)?;
        let (parent_grant_hash, content_key_epoch) = {
            let mut inner = map.key(10)?.map()?;
            let parent = inner.key(1)?.option(Digest::decode)?;
            let epoch = inner.key(2)?.u32()?;
            inner.end()?;
            (parent, epoch)
        };
        let wrapped_capabilities = hpke::Sealed::decode(map.key(11)?)?;
        let attribution = AttributionMode::from_code(map.key(12)?.u16()?)
            .ok_or(codec::CodecError::Invalid("unknown Grant attribution mode"))?;
        let issued_at = Timestamp::decode(map.key(13)?)?;
        let quota = GrantQuota::decode(map.key(14)?)?;
        map.end()?;
        if max_delegation_depth > MAX_DELEGATION_DEPTH {
            return Err(codec::CodecError::Invalid(
                "delegation depth exceeds the protocol maximum",
            ));
        }
        if valid_until <= valid_from || issued_at.is_at_or_after(valid_until) {
            return Err(codec::CodecError::Invalid(
                "grant validity interval is empty",
            ));
        }
        Ok(Self {
            version,
            grant_id,
            target,
            rights,
            valid_from,
            valid_until,
            max_delegation_depth,
            quota,
            invitation,
            grantor_api_public_key,
            issued_at,
            parent_grant_hash,
            content_key_epoch,
            attribution,
            wrapped_capabilities,
        })
    }
}

/// The delegate's countersignature (§15.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantAcceptance {
    /// The offer this accepts.
    pub offer_hash: Digest,
    /// Commitment to the complete signed Invitation.
    pub invitation_hash: Digest,
    /// Fresh per-Drop API authority selected by the delegate after opening the offer.
    pub delegate_api_public_key: VerifyingKey,
    /// Optional content Persona. Present only for transferable Audit attribution.
    pub delegate_persona: Option<VerifyingKey>,
    /// The delegate's own clock at acceptance. Client-asserted.
    pub accepted_at: Timestamp,
    /// Proof that the original Invitation holder accepted this exact offer.
    pub invitation_signature: Signature,
    /// Proof of possession of the newly selected per-Drop API key.
    pub api_signature: Signature,
    /// Optional Audit Persona signature over the same acceptance.
    pub persona_signature: Option<Signature>,
}

impl GrantAcceptance {
    /// Signs an acceptance with both the Invitation authority and a fresh
    /// per-Drop API authority. Audit mode additionally binds a content Persona.
    pub fn sign(
        offer: &GrantOffer,
        invitation_authority: &AuthoritySeed,
        delegate_authority: &AuthoritySeed,
        persona: Option<&SigningKey>,
        accepted_at: Timestamp,
    ) -> Self {
        let offer_hash = offer.hash();
        let invitation_hash = offer.invitation.hash();
        let delegate_api_public_key = delegate_authority.public();
        let delegate_persona = persona.map(SigningKey::verifying_key);
        let bytes = acceptance_bytes(
            offer_hash,
            invitation_hash,
            delegate_api_public_key,
            delegate_persona,
            accepted_at,
        );
        let invitation_signature = invitation_authority
            .signing_key()
            .sign(labels::GRANT_INVITATION_ACCEPTANCE_SIGNATURE, &bytes);
        let api_signature = delegate_authority
            .signing_key()
            .sign(labels::GRANT_SCOPED_API_ACCEPTANCE_SIGNATURE, &bytes);
        let persona_signature =
            persona.map(|key| key.sign(labels::GRANT_PERSONA_ACCEPTANCE_SIGNATURE, &bytes));
        Self {
            offer_hash,
            invitation_hash,
            delegate_api_public_key,
            delegate_persona,
            accepted_at,
            invitation_signature,
            api_signature,
            persona_signature,
        }
    }
}

fn acceptance_bytes(
    offer_hash: Digest,
    invitation_hash: Digest,
    delegate_api_public_key: VerifyingKey,
    delegate_persona: Option<VerifyingKey>,
    accepted_at: Timestamp,
) -> Vec<u8> {
    let mut writer = Writer::with_capacity(256);
    let mut map = writer.map(5);
    offer_hash.encode(map.key(1));
    invitation_hash.encode(map.key(2));
    delegate_api_public_key.encode(map.key(3));
    match delegate_persona {
        None => map.key(4).null(),
        Some(persona) => persona.encode(map.key(4)),
    }
    accepted_at.encode(map.key(5));
    map.finish();
    writer.into_vec()
}

impl Encode for GrantAcceptance {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(8);
        self.offer_hash.encode(map.key(1));
        self.invitation_hash.encode(map.key(2));
        self.delegate_api_public_key.encode(map.key(3));
        match self.delegate_persona {
            None => map.key(4).null(),
            Some(persona) => persona.encode(map.key(4)),
        }
        self.accepted_at.encode(map.key(5));
        self.invitation_signature.encode(map.key(6));
        self.api_signature.encode(map.key(7));
        match self.persona_signature {
            None => map.key(8).null(),
            Some(signature) => signature.encode(map.key(8)),
        }
        map.finish();
    }
}

impl Decode for GrantAcceptance {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let offer_hash = Digest::decode(map.key(1)?)?;
        let invitation_hash = Digest::decode(map.key(2)?)?;
        let delegate_api_public_key = VerifyingKey::decode(map.key(3)?)?;
        let delegate_persona = map.key(4)?.option(VerifyingKey::decode)?;
        let accepted_at = Timestamp::decode(map.key(5)?)?;
        let invitation_signature = Signature::decode(map.key(6)?)?;
        let api_signature = Signature::decode(map.key(7)?)?;
        let persona_signature = map.key(8)?.option(Signature::decode)?;
        map.end()?;
        Ok(Self {
            offer_hash,
            invitation_hash,
            delegate_api_public_key,
            delegate_persona,
            accepted_at,
            invitation_signature,
            api_signature,
            persona_signature,
        })
    }
}

/// A complete, countersigned Grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The offer.
    pub offer: GrantOffer,
    /// Mode-neutral authorization signature by the installed grantor API key.
    pub grantor_signature: Signature,
    /// The delegate's acceptance.
    pub acceptance: GrantAcceptance,
}

/// Signed Head policy needed to validate public Grant evidence as one service
/// authority. Keeping it as one value prevents callers from omitting a policy
/// dimension when this verification contract evolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantAuthorityPolicy {
    /// Rights held by the root authority.
    pub root_rights: Rights,
    /// Current protocol version.
    pub version: Version,
    /// Exact Drop scope.
    pub scope: DropScope,
    /// Head attribution policy.
    pub attribution: AttributionMode,
    /// Current content epoch. Older installed Grants remain reconstructible.
    pub current_epoch: u32,
    /// Verification time.
    pub now: Timestamp,
}

impl Grant {
    /// The Grant hash, by which a subordinate Grant names this one as parent.
    pub fn hash(&self) -> Digest {
        hash::tagged(labels::GRANT_HASH, &[&self.to_canonical()])
    }

    /// Verifies both signatures, the binding between them, and attenuation.
    ///
    /// `parent` is the Grant this one descends from, or `None` for a Grant issued
    /// directly by a Drop's controller, in which case `root_rights` bounds it.
    pub fn verify(
        &self,
        parent: Option<&Grant>,
        root_rights: Rights,
        now: Timestamp,
    ) -> Result<(), GrantError> {
        self.verify_evidence(now)?;

        // Attenuation and depth against the parent.
        let (available, remaining_depth) = if let Some(parent) = parent {
            {
                if self.offer.parent_grant_hash != Some(parent.hash()) {
                    return Err(GrantError::BrokenChain);
                }
                if self.offer.grantor_api_public_key != parent.acceptance.delegate_api_public_key {
                    return Err(GrantError::BadSignature);
                }
                if self.offer.version != parent.offer.version
                    || self.offer.target != parent.offer.target
                    || self.offer.attribution != parent.offer.attribution
                    || self.offer.content_key_epoch < parent.offer.content_key_epoch
                {
                    return Err(GrantError::PolicyMismatch);
                }
                if !parent.offer.rights.contains(Rights::DELEGATE) {
                    return Err(GrantError::NotDelegable);
                }
                if parent.offer.max_delegation_depth == 0 {
                    return Err(GrantError::DepthExhausted);
                }
                if self.offer.valid_from < parent.offer.valid_from
                    || self.offer.valid_until > parent.offer.valid_until
                {
                    return Err(GrantError::OutlivesParent);
                }
                if !parent.offer.quota.attenuates_to(self.offer.quota) {
                    return Err(GrantError::Amplification);
                }
                (
                    parent.offer.rights,
                    parent.offer.max_delegation_depth.saturating_sub(1),
                )
            }
        } else {
            if self.offer.parent_grant_hash.is_some() {
                return Err(GrantError::BrokenChain);
            }
            (root_rights, MAX_DELEGATION_DEPTH)
        };
        if !available.attenuates_to(self.offer.rights) {
            return Err(GrantError::Amplification);
        }
        if self.offer.max_delegation_depth > remaining_depth {
            return Err(GrantError::DepthExhausted);
        }
        Ok(())
    }

    /// Verifies public Grant evidence against the current signed Head policy
    /// and the content-blind service's authenticated parent authority.
    pub fn verify_for_authority(
        &self,
        parent: Option<&crate::wire::ServerAuthority>,
        policy: GrantAuthorityPolicy,
    ) -> Result<(), GrantError> {
        self.verify_evidence(policy.now)?;
        if policy.now.is_at_or_after(self.offer.invitation.expiry) {
            return Err(GrantError::Expired);
        }
        if self.offer.version != policy.version
            || self.offer.target != TargetScope::Drop(policy.scope)
            || self.offer.attribution != policy.attribution
            || self.offer.content_key_epoch > policy.current_epoch
        {
            return Err(GrantError::PolicyMismatch);
        }
        let (available, remaining_depth) = if let Some(parent) = parent {
            if self.offer.parent_grant_hash != Some(parent.grant_hash)
                || self.offer.grantor_api_public_key != parent.public_key
                || !parent.rights.contains(Rights::DELEGATE)
                || parent.depth == 0
                || self.offer.valid_from < parent.valid_from
                || self.offer.valid_until > parent.valid_until
            {
                return Err(GrantError::BrokenChain);
            }
            if !parent.quota.attenuates_to(self.offer.quota) {
                return Err(GrantError::Amplification);
            }
            (parent.rights, parent.depth.saturating_sub(1))
        } else {
            if self.offer.parent_grant_hash.is_some() {
                return Err(GrantError::BrokenChain);
            }
            (policy.root_rights, MAX_DELEGATION_DEPTH)
        };
        if !available.attenuates_to(self.offer.rights) {
            return Err(GrantError::Amplification);
        }
        if self.offer.max_delegation_depth > remaining_depth {
            return Err(GrantError::DepthExhausted);
        }
        Ok(())
    }

    fn verify_evidence(&self, now: Timestamp) -> Result<(), GrantError> {
        self.offer.invitation.verify(self.offer.issued_at)?;
        if self.offer.version != self.offer.invitation.version {
            return Err(GrantError::SuiteMismatch);
        }
        self.offer
            .grantor_api_public_key
            .verify(
                labels::GRANT_OFFER_SIGNATURE,
                &self.offer.to_canonical(),
                &self.grantor_signature,
            )
            .map_err(|_| GrantError::BadSignature)?;

        // The original Invitation holder and the fresh per-Drop API key both
        // accepted this exact offer.
        if self.acceptance.offer_hash != self.offer.hash()
            || self.acceptance.invitation_hash != self.offer.invitation.hash()
        {
            return Err(GrantError::AcceptanceMismatch);
        }
        self.offer
            .invitation
            .api_public_key
            .verify(
                labels::GRANT_INVITATION_ACCEPTANCE_SIGNATURE,
                &acceptance_bytes(
                    self.acceptance.offer_hash,
                    self.acceptance.invitation_hash,
                    self.acceptance.delegate_api_public_key,
                    self.acceptance.delegate_persona,
                    self.acceptance.accepted_at,
                ),
                &self.acceptance.invitation_signature,
            )
            .map_err(|_| GrantError::BadSignature)?;
        let bytes = acceptance_bytes(
            self.acceptance.offer_hash,
            self.acceptance.invitation_hash,
            self.acceptance.delegate_api_public_key,
            self.acceptance.delegate_persona,
            self.acceptance.accepted_at,
        );
        self.acceptance
            .delegate_api_public_key
            .verify(
                labels::GRANT_SCOPED_API_ACCEPTANCE_SIGNATURE,
                &bytes,
                &self.acceptance.api_signature,
            )
            .map_err(|_| GrantError::BadSignature)?;
        if self.offer.attribution == AttributionMode::Audit {
            let (Some(persona), Some(signature)) = (
                self.acceptance.delegate_persona,
                self.acceptance.persona_signature,
            ) else {
                return Err(GrantError::PolicyMismatch);
            };
            persona
                .verify(
                    labels::GRANT_PERSONA_ACCEPTANCE_SIGNATURE,
                    &bytes,
                    &signature,
                )
                .map_err(|_| GrantError::BadSignature)?;
        } else if self.acceptance.delegate_persona.is_some()
            || self.acceptance.persona_signature.is_some()
        {
            return Err(GrantError::PolicyMismatch);
        }

        // Validity window.
        if self.offer.issued_at > now
            || self.acceptance.accepted_at > now
            || self.offer.invitation.expiry > self.offer.issued_at.saturating_add(MAX_LIFETIME)
            || self.acceptance.accepted_at < self.offer.issued_at
            || self.acceptance.accepted_at < self.offer.valid_from
            || self
                .acceptance
                .accepted_at
                .is_at_or_after(self.offer.valid_until)
            || now < self.offer.valid_from
            || now.is_at_or_after(self.offer.valid_until)
            || self
                .offer
                .issued_at
                .is_at_or_after(self.offer.invitation.expiry)
            || self
                .acceptance
                .accepted_at
                .is_at_or_after(self.offer.invitation.expiry)
        {
            return Err(GrantError::Expired);
        }
        Ok(())
    }

    /// The server-enforceable summary of this Grant.
    pub fn record(&self) -> GrantRecord {
        GrantRecord {
            grant_id: self.offer.grant_id,
            rights: self.offer.rights,
            api_public_key: self.acceptance.delegate_api_public_key,
            valid_from: self.offer.valid_from,
            valid_until: self.offer.valid_until,
            quota: self.offer.quota,
            parent: self.offer.parent_grant_hash,
            depth: self.offer.max_delegation_depth,
            delegate_persona: self.acceptance.delegate_persona,
            grant_hash: self.hash(),
            envelope: None,
            revoked: false,
        }
    }
}

impl Encode for Grant {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(3);
        self.offer.encode(map.key(1));
        self.grantor_signature.encode(map.key(2));
        self.acceptance.encode(map.key(3));
        map.finish();
    }
}

impl Decode for Grant {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let offer = GrantOffer::decode(map.key(1)?)?;
        let grantor_signature = Signature::decode(map.key(2)?)?;
        let acceptance = GrantAcceptance::decode(map.key(3)?)?;
        map.end()?;
        Ok(Self {
            offer,
            grantor_signature,
            acceptance,
        })
    }
}

/// The summary of a Grant that the Head records and the server enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRecord {
    /// Identifier and revocation handle.
    pub grant_id: GrantId,
    /// Exactly what the holder may do.
    pub rights: Rights,
    /// The authorization key the server checks request signatures against.
    pub api_public_key: VerifyingKey,
    /// Not valid before.
    pub valid_from: Timestamp,
    /// Not valid at or after.
    pub valid_until: Timestamp,
    /// Authenticated per-Grant resource ceilings.
    pub quota: GrantQuota,
    /// The parent Grant's hash, if delegated.
    pub parent: Option<Digest>,
    /// Remaining delegation depth.
    pub depth: u8,
    /// The delegate's Persona, so revisions can be attributed by readers.
    pub delegate_persona: Option<VerifyingKey>,
    /// Hash of the full Grant, so the record commits to it.
    pub grant_hash: Digest,
    /// Address of the immutable complete countersigned Grant; absent only at root.
    pub envelope: Option<crate::ids::Locator>,
    /// Whether the Grant has been revoked.
    pub revoked: bool,
}

impl GrantRecord {
    /// The record for the Drop creator's own root authority.
    pub fn root(
        api_public_key: VerifyingKey,
        owner_persona: VerifyingKey,
        valid_until: Timestamp,
    ) -> Self {
        Self::root_for_attribution(
            api_public_key,
            owner_persona,
            valid_until,
            AttributionMode::Audit,
        )
    }

    /// Root record with Persona evidence only when the Drop explicitly uses
    /// audit-content attribution.
    pub fn root_for_attribution(
        api_public_key: VerifyingKey,
        owner_persona: VerifyingKey,
        valid_until: Timestamp,
        attribution: AttributionMode,
    ) -> Self {
        Self {
            grant_id: crate::ids::ROOT_GRANT_ID,
            rights: Rights::CONTROLLER,
            api_public_key,
            valid_from: Timestamp::EPOCH,
            valid_until,
            quota: GrantQuota::CONTROLLER,
            parent: None,
            depth: MAX_DELEGATION_DEPTH,
            delegate_persona: (attribution == AttributionMode::Audit).then_some(owner_persona),
            grant_hash: Digest::default(),
            envelope: None,
            revoked: false,
        }
    }

    /// Whether this record authorises `required` at `now`.
    pub fn authorises(&self, required: Rights, now: Timestamp) -> bool {
        !self.revoked
            && now >= self.valid_from
            && !now.is_at_or_after(self.valid_until)
            && self.rights.contains(required)
    }

    /// Binds this summary to its exact immutable countersigned Grant object.
    #[must_use]
    pub fn with_envelope(mut self, locator: crate::ids::Locator) -> Self {
        self.envelope = Some(locator);
        self
    }

    /// Canonical service-visible authority derived from this same record.
    pub fn server_authority(&self) -> crate::wire::ServerAuthority {
        crate::wire::ServerAuthority {
            grant_id: self.grant_id,
            grant_hash: self.grant_hash,
            envelope: self.envelope,
            parent_grant_hash: self.parent,
            depth: self.depth,
            public_key: self.api_public_key,
            delegate_persona: self.delegate_persona,
            rights: self.rights,
            valid_from: self.valid_from,
            valid_until: self.valid_until,
            quota: self.quota,
            revoked: self.revoked,
        }
    }

    /// Reconstructs the reader-visible record from the manifest-authenticated
    /// service ACL. This is the single authority source used after fetching a
    /// Head; encrypted Head cells are never allowed to disagree with it.
    pub fn from_server_authority(authority: &crate::wire::ServerAuthority) -> Self {
        Self {
            grant_id: authority.grant_id,
            rights: authority.rights,
            api_public_key: authority.public_key,
            valid_from: authority.valid_from,
            valid_until: authority.valid_until,
            quota: authority.quota,
            parent: authority.parent_grant_hash,
            depth: authority.depth,
            delegate_persona: authority.delegate_persona,
            grant_hash: authority.grant_hash,
            envelope: authority.envelope,
            revoked: authority.revoked,
        }
    }

    /// Stable commitment revisions use to bind attribution to this exact Grant.
    ///
    /// Revocation is intentionally excluded: revoking a Grant prevents future
    /// writes but must not retroactively invalidate revisions it validly signed.
    pub fn attribution_commitment(&self) -> Digest {
        let mut writer = Writer::with_capacity(288);
        let mut map = writer.map(11);
        self.grant_id.encode(map.key(1));
        self.rights.encode(map.key(2));
        self.api_public_key.encode(map.key(3));
        self.valid_from.encode(map.key(4));
        self.valid_until.encode(map.key(5));
        match self.parent {
            None => map.key(6).null(),
            Some(parent) => parent.encode(map.key(6)),
        }
        map.key(7).uint(u64::from(self.depth));
        match self.delegate_persona {
            None => map.key(8).null(),
            Some(persona) => persona.encode(map.key(8)),
        }
        self.grant_hash.encode(map.key(9));
        match self.envelope {
            None => map.key(10).null(),
            Some(locator) => locator.encode(map.key(10)),
        }
        self.quota.encode(map.key(11));
        map.finish();
        hash::tagged(labels::GRANT_RECORD, &[&writer.into_vec()])
    }
}

impl Encode for GrantRecord {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(12);
        self.grant_id.encode(map.key(1));
        self.rights.encode(map.key(2));
        self.api_public_key.encode(map.key(3));
        self.valid_from.encode(map.key(4));
        self.valid_until.encode(map.key(5));
        match &self.parent {
            None => map.key(6).null(),
            Some(parent) => parent.encode(map.key(6)),
        }
        map.key(7).uint(u64::from(self.depth));
        match &self.delegate_persona {
            None => map.key(8).null(),
            Some(persona) => persona.encode(map.key(8)),
        }
        self.grant_hash.encode(map.key(9));
        map.key(10).bool(self.revoked);
        match self.envelope {
            None => map.key(11).null(),
            Some(locator) => locator.encode(map.key(11)),
        }
        self.quota.encode(map.key(12));
        map.finish();
    }
}

impl Decode for GrantRecord {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let grant_id = GrantId::decode(map.key(1)?)?;
        let rights = Rights::decode(map.key(2)?)?;
        let api_public_key = VerifyingKey::decode(map.key(3)?)?;
        let valid_from = Timestamp::decode(map.key(4)?)?;
        let valid_until = Timestamp::decode(map.key(5)?)?;
        let parent = map.key(6)?.option(Digest::decode)?;
        let depth = map.key(7)?.u8()?;
        let delegate_persona = map.key(8)?.option(VerifyingKey::decode)?;
        let grant_hash = Digest::decode(map.key(9)?)?;
        let revoked = map.key(10)?.bool()?;
        let envelope = map.key(11)?.option(crate::ids::Locator::decode)?;
        let quota = GrantQuota::decode(map.key(12)?)?;
        map.end()?;
        Ok(Self {
            grant_id,
            rights,
            api_public_key,
            valid_from,
            valid_until,
            quota,
            parent,
            depth,
            delegate_persona,
            grant_hash,
            envelope,
            revoked,
        })
    }
}

/// A Grant is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    /// A signature did not verify.
    #[error("grant signature did not verify")]
    BadSignature,
    /// The acceptance does not cover this offer.
    #[error("acceptance does not match the offer")]
    AcceptanceMismatch,
    /// The Grant or invitation is outside its validity window.
    #[error("grant is expired or not yet valid")]
    Expired,
    /// The Grant claims rights or resource quota its parent does not hold.
    #[error("grant claims more authority or resource quota than its parent")]
    Amplification,
    /// The parent reference does not match the supplied parent.
    #[error("delegation chain is broken")]
    BrokenChain,
    /// The parent Grant does not carry the delegate right.
    #[error("parent grant may not delegate")]
    NotDelegable,
    /// Delegation depth is exhausted.
    #[error("delegation depth is exhausted")]
    DepthExhausted,
    /// The Grant's validity window exceeds its parent's.
    #[error("grant validity window exceeds its parent")]
    OutlivesParent,
    /// HPKE sealing or opening failed.
    #[error("grant capability envelope could not be sealed or opened")]
    Sealing,
    /// The unwrapped capabilities were malformed.
    #[error("grant capability envelope is malformed")]
    Malformed,
    /// Signed policy and conveyed capability semantics disagree.
    #[error("grant target, epoch, version, or attribution policy does not match")]
    PolicyMismatch,
    /// The invitation's KEM does not match the offer's suite.
    #[error("invitation and grant use different algorithm suites")]
    SuiteMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DropSecrets;

    const NOW: Timestamp = Timestamp::from_secs(1_700_000_000);

    fn later(seconds: u64) -> Timestamp {
        Timestamp::from_secs(1_700_000_000 + seconds)
    }

    struct Delegate {
        invitation: Invitation,
        hpke_private: hpke::PrivateKey,
        authority: AuthoritySeed,
        persona: SigningKey,
    }

    fn delegate(seed: u8, rights: Rights, suite: Suite) -> Delegate {
        let device_root = SymmetricKey::new([seed; 32]);
        let invitation_id = InvitationId::from_bytes([seed; 16]);
        let (hpke_private, hpke_public, api_key) =
            Invitation::derive_keys(&device_root, invitation_id, suite);
        let invitation = Invitation::create(
            Version::with_suite(suite),
            invitation_id,
            hpke_public,
            &api_key,
            rights,
            later(3600),
            "review please",
        );
        Delegate {
            invitation,
            hpke_private,
            authority: api_key,
            persona: SigningKey::from_seed(&SymmetricKey::new([seed.wrapping_add(100); 32])),
        }
    }

    impl Delegate {
        fn scoped_authority(&self, scope: DropScope, offer: Digest) -> AuthoritySeed {
            let root = SymmetricKey::new(*self.authority.expose());
            AuthoritySeed::from_secret(kdf::derive::<32>(
                &root,
                &[
                    labels::DELEGATE_API_SEED,
                    scope.as_bytes(),
                    offer.as_bytes(),
                ],
            ))
        }
    }

    fn capabilities(secrets: &DropSecrets, epochs: &[u32]) -> WrappedCapabilities {
        WrappedCapabilities {
            scope: secrets.scope,
            genesis_authority: secrets.authority.public(),
            locator_key: secrets.root.locator_key(),
            epochs: epochs
                .iter()
                .map(|e| (*e, secrets.root.epoch_key(*e)))
                .collect(),
            attribution: AttributionMode::Audit,
        }
    }

    fn issue(
        secrets: &DropSecrets,
        grantor: &AuthoritySeed,
        delegate: &Delegate,
        rights: Rights,
        depth: u8,
        parent: Option<&Grant>,
    ) -> Grant {
        issue_with_quota(
            secrets,
            grantor,
            delegate,
            rights,
            depth,
            GrantQuota::FAIR,
            parent,
        )
    }

    fn issue_with_quota(
        secrets: &DropSecrets,
        grantor: &AuthoritySeed,
        delegate: &Delegate,
        rights: Rights,
        depth: u8,
        quota: GrantQuota,
        parent: Option<&Grant>,
    ) -> Grant {
        let offer = GrantOffer::create(
            delegate.invitation.version,
            GrantId::from_bytes([u8::try_from(rights.bits() & 0xFF).unwrap_or(0); 16]),
            TargetScope::Drop(secrets.scope),
            rights,
            NOW,
            later(1800),
            depth,
            quota,
            &delegate.invitation,
            grantor.public(),
            NOW,
            parent.map(Grant::hash),
            0,
            &capabilities(secrets, &[0]),
        )
        .unwrap();
        let signature = grantor
            .signing_key()
            .sign(labels::GRANT_OFFER_SIGNATURE, &offer.to_canonical());
        let delegate_authority = delegate.scoped_authority(secrets.scope, offer.hash());
        let acceptance = GrantAcceptance::sign(
            &offer,
            &delegate.authority,
            &delegate_authority,
            Some(&delegate.persona),
            NOW,
        );
        Grant {
            offer,
            grantor_signature: signature,
            acceptance,
        }
    }

    #[test]
    fn invitations_verify_and_bind_the_authorization_key() {
        let delegate = delegate(1, Rights::EDITOR, Suite::Classical);
        delegate.invitation.verify(NOW).unwrap();

        // §6.2.10: an invitation naming someone else's authorization key must fail.
        let mut forged = delegate.invitation.clone();
        forged.api_public_key = SigningKey::from_seed(&SymmetricKey::new([99; 32])).verifying_key();
        assert_eq!(forged.verify(NOW), Err(GrantError::BadSignature));

        // An expired invitation is refused.
        assert_eq!(
            delegate.invitation.verify(later(7200)),
            Err(GrantError::Expired)
        );
    }

    #[test]
    fn a_full_countersigned_grant_verifies_and_delivers_keys() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(2, Rights::EDITOR, Suite::Classical);
        let grant = issue(&secrets, &grantor, &delegate, Rights::EDITOR, 2, None);

        grant.verify(None, Rights::CONTROLLER, NOW).unwrap();

        // §6.2.11: the delegate actually receives usable content material.
        let unwrapped = grant
            .offer
            .unwrap_capabilities(&delegate.hpke_private)
            .unwrap();
        assert_eq!(unwrapped.scope, secrets.scope);
        assert_eq!(unwrapped.locator_key.head(), secrets.head_locator());
        assert_eq!(unwrapped.epochs.get(&0), Some(&secrets.root.epoch_key(0)));
    }

    #[test]
    fn the_post_quantum_suite_delivers_the_same_grant() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(3, Rights::READER, Suite::Hybrid);
        let grant = issue(&secrets, &grantor, &delegate, Rights::READER, 0, None);
        grant.verify(None, Rights::CONTROLLER, NOW).unwrap();
        let unwrapped = grant
            .offer
            .unwrap_capabilities(&delegate.hpke_private)
            .unwrap();
        assert_eq!(unwrapped.scope, secrets.scope);
        assert!(delegate.invitation.hpke_public_key.kem().is_post_quantum());
    }

    /// §6.2.13: "Countersign" must be cryptography, not a product word.
    #[test]
    fn a_grant_without_a_valid_acceptance_is_not_a_grant() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(4, Rights::EDITOR, Suite::Classical);
        let grant = issue(&secrets, &grantor, &delegate, Rights::EDITOR, 1, None);

        // Acceptance of a different offer.
        let mut swapped = grant.clone();
        swapped.acceptance.offer_hash = Digest::from_bytes([7; 32]);
        assert_eq!(
            swapped.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::AcceptanceMismatch)
        );

        // Acceptance signed by someone other than the named Persona.
        let mut impersonated = grant.clone();
        impersonated.acceptance.delegate_persona =
            Some(SigningKey::from_seed(&SymmetricKey::new([55; 32])).verifying_key());
        assert_eq!(
            impersonated.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::BadSignature)
        );

        let mut wrong_invitation_proof = grant.clone();
        wrong_invitation_proof.acceptance.invitation_signature = grant.acceptance.api_signature;
        assert_eq!(
            wrong_invitation_proof.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::BadSignature)
        );

        let mut wrong_scoped_api_proof = grant.clone();
        wrong_scoped_api_proof.acceptance.api_signature = grant.acceptance.invitation_signature;
        assert_eq!(
            wrong_scoped_api_proof.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::BadSignature)
        );
    }

    #[test]
    fn a_grant_requires_the_embedded_invitation_signature() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(41, Rights::EDITOR, Suite::Classical);
        let mut grant = issue(&secrets, &grantor, &delegate, Rights::EDITOR, 1, None);

        // Re-sign the complete offer and acceptance after corrupting the
        // Invitation. This isolates the Invitation's own proof: neither outer
        // signature is allowed to substitute for it.
        grant.offer.invitation.signature = Signature::from_bytes([0; 64]);
        grant.grantor_signature = grantor
            .signing_key()
            .sign(labels::GRANT_OFFER_SIGNATURE, &grant.offer.to_canonical());
        let scoped = delegate.scoped_authority(secrets.scope, grant.offer.hash());
        grant.acceptance = GrantAcceptance::sign(
            &grant.offer,
            &delegate.authority,
            &scoped,
            Some(&delegate.persona),
            NOW,
        );

        assert_eq!(
            grant.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::BadSignature)
        );
    }

    #[test]
    fn a_tampered_offer_breaks_the_grantor_signature() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(5, Rights::READER, Suite::Classical);
        let mut grant = issue(&secrets, &grantor, &delegate, Rights::READER, 0, None);
        grant.offer.rights = Rights::CONTROLLER;
        assert_eq!(
            grant.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::BadSignature),
            "changing the offer must invalidate the grantor signature"
        );
    }

    /// `R-GRANT-02`: a subordinate Grant may never exceed its parent.
    #[test]
    fn delegation_cannot_amplify_rights() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let editor_delegate = delegate(6, Rights::EDITOR, Suite::Classical);
        let parent = issue(
            &secrets,
            &grantor,
            &editor_delegate,
            Rights::EDITOR | Rights::DELEGATE,
            2,
            None,
        );
        parent.verify(None, Rights::CONTROLLER, NOW).unwrap();

        let child_delegate = delegate(7, Rights::CONTROLLER, Suite::Classical);
        let child_grantor = editor_delegate.scoped_authority(secrets.scope, parent.offer.hash());
        let child = issue(
            &secrets,
            &child_grantor,
            &child_delegate,
            Rights::CONTROLLER,
            1,
            Some(&parent),
        );
        assert_eq!(
            child.verify(Some(&parent), Rights::CONTROLLER, NOW),
            Err(GrantError::Amplification)
        );

        // Attenuating instead of amplifying is accepted.
        let ok = issue(
            &secrets,
            &child_grantor,
            &child_delegate,
            Rights::READER,
            0,
            Some(&parent),
        );
        ok.verify(Some(&parent), Rights::CONTROLLER, NOW).unwrap();
    }

    #[test]
    fn delegation_cannot_amplify_any_resource_class() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let parent_delegate = delegate(25, Rights::EDITOR | Rights::DELEGATE, Suite::Classical);
        let parent = issue(
            &secrets,
            &grantor,
            &parent_delegate,
            Rights::EDITOR | Rights::DELEGATE,
            2,
            None,
        );
        let child_delegate = delegate(26, Rights::EDITOR, Suite::Classical);
        let child_grantor = parent_delegate.scoped_authority(secrets.scope, parent.offer.hash());
        let child = issue_with_quota(
            &secrets,
            &child_grantor,
            &child_delegate,
            Rights::EDITOR,
            1,
            GrantQuota::CONTROLLER,
            Some(&parent),
        );

        assert_eq!(
            child.verify(Some(&parent), Rights::CONTROLLER, NOW),
            Err(GrantError::Amplification)
        );
        let parent_authority = parent.record().server_authority();
        assert_eq!(
            child.verify_for_authority(
                Some(&parent_authority),
                GrantAuthorityPolicy {
                    root_rights: Rights::CONTROLLER,
                    version: Version::CURRENT,
                    scope: secrets.scope,
                    attribution: AttributionMode::Audit,
                    current_epoch: 0,
                    now: NOW,
                },
            ),
            Err(GrantError::Amplification)
        );
    }

    #[test]
    fn a_parent_without_delegate_rights_cannot_issue() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let parent_delegate = delegate(8, Rights::EDITOR, Suite::Classical);
        let parent = issue(
            &secrets,
            &grantor,
            &parent_delegate,
            Rights::EDITOR,
            2,
            None,
        );

        let child_delegate = delegate(9, Rights::READER, Suite::Classical);
        let parent_authority = parent_delegate.scoped_authority(secrets.scope, parent.offer.hash());
        let child = issue(
            &secrets,
            &parent_authority,
            &child_delegate,
            Rights::READER,
            0,
            Some(&parent),
        );
        assert_eq!(
            child.verify(Some(&parent), Rights::CONTROLLER, NOW),
            Err(GrantError::NotDelegable)
        );
    }

    #[test]
    fn a_broken_parent_reference_is_rejected() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let parent_delegate = delegate(10, Rights::CONTROLLER, Suite::Classical);
        let parent = issue(
            &secrets,
            &grantor,
            &parent_delegate,
            Rights::CONTROLLER,
            3,
            None,
        );
        let other = issue(
            &secrets,
            &grantor,
            &parent_delegate,
            Rights::EDITOR,
            1,
            None,
        );

        let child_delegate = delegate(11, Rights::READER, Suite::Classical);
        let parent_authority = parent_delegate.scoped_authority(secrets.scope, parent.offer.hash());
        let child = issue(
            &secrets,
            &parent_authority,
            &child_delegate,
            Rights::READER,
            0,
            Some(&parent),
        );
        assert_eq!(
            child.verify(Some(&other), Rights::CONTROLLER, NOW),
            Err(GrantError::BrokenChain)
        );
        assert_eq!(
            child.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::BrokenChain)
        );
    }

    #[test]
    fn the_capability_envelope_is_bound_to_the_offer_policy() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(12, Rights::READER, Suite::Classical);
        let grant = issue(&secrets, &grantor, &delegate, Rights::READER, 0, None);

        // Replaying the sealed envelope under a different rights claim must fail.
        let mut forged = grant.offer.clone();
        forged.rights = Rights::EDITOR;
        assert_eq!(
            forged
                .unwrap_capabilities(&delegate.hpke_private)
                .unwrap_err(),
            GrantError::Sealing
        );

        // Attribution is intentionally checked after opening as well as by the
        // countersignatures; it is not an independently choosable policy view.
        let mut wrong_attribution = grant.offer.clone();
        wrong_attribution.attribution = AttributionMode::GroupAmbiguous;
        assert_eq!(
            wrong_attribution
                .unwrap_capabilities(&delegate.hpke_private)
                .unwrap_err(),
            GrantError::PolicyMismatch
        );
    }

    #[test]
    fn offer_creation_rejects_foreign_scope_and_incoherent_epochs() {
        let secrets = DropSecrets::generate().unwrap();
        let foreign = DropSecrets::generate().unwrap();
        let delegate = delegate(15, Rights::READER, Suite::Classical);
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let terms = |target, epoch, capabilities: &WrappedCapabilities| {
            GrantOffer::create(
                delegate.invitation.version,
                GrantId::from_bytes([15; 16]),
                target,
                Rights::READER,
                NOW,
                later(1800),
                0,
                GrantQuota::FAIR,
                &delegate.invitation,
                grantor.public(),
                NOW,
                None,
                epoch,
                capabilities,
            )
        };

        assert_eq!(
            terms(
                TargetScope::Drop(foreign.scope),
                0,
                &capabilities(&secrets, &[0]),
            )
            .unwrap_err(),
            GrantError::PolicyMismatch
        );
        assert_eq!(
            terms(
                TargetScope::Drop(secrets.scope),
                1,
                &capabilities(&secrets, &[0]),
            )
            .unwrap_err(),
            GrantError::PolicyMismatch
        );
        assert_eq!(
            terms(
                TargetScope::Drop(secrets.scope),
                0,
                &capabilities(&secrets, &[0, 1]),
            )
            .unwrap_err(),
            GrantError::PolicyMismatch
        );
    }

    #[test]
    fn acceptance_must_occur_inside_the_grants_validity_window() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(16, Rights::READER, Suite::Classical);
        let mut grant = issue(&secrets, &grantor, &delegate, Rights::READER, 0, None);

        let delegate_authority = delegate.scoped_authority(secrets.scope, grant.offer.hash());
        grant.acceptance = GrantAcceptance::sign(
            &grant.offer,
            &delegate.authority,
            &delegate_authority,
            Some(&delegate.persona),
            Timestamp::EPOCH,
        );
        assert_eq!(
            grant.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::Expired)
        );

        grant.acceptance = GrantAcceptance::sign(
            &grant.offer,
            &delegate.authority,
            &delegate_authority,
            Some(&delegate.persona),
            grant.offer.valid_until,
        );
        assert_eq!(
            grant.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::Expired)
        );
    }

    #[test]
    fn grant_evidence_cannot_be_dated_after_server_verification() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(17, Rights::READER, Suite::Classical);
        let mut grant = issue(&secrets, &grantor, &delegate, Rights::READER, 0, None);
        let delegate_authority = delegate.scoped_authority(secrets.scope, grant.offer.hash());

        grant.acceptance = GrantAcceptance::sign(
            &grant.offer,
            &delegate.authority,
            &delegate_authority,
            Some(&delegate.persona),
            later(60),
        );
        assert_eq!(
            grant.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::Expired)
        );

        let offer = GrantOffer::create(
            delegate.invitation.version,
            GrantId::from_bytes([17; 16]),
            TargetScope::Drop(secrets.scope),
            Rights::READER,
            NOW,
            later(1800),
            0,
            GrantQuota::FAIR,
            &delegate.invitation,
            grantor.public(),
            later(60),
            None,
            0,
            &capabilities(&secrets, &[0]),
        )
        .unwrap();
        let grantor_signature = grantor
            .signing_key()
            .sign(labels::GRANT_OFFER_SIGNATURE, &offer.to_canonical());
        let delegate_authority = delegate.scoped_authority(secrets.scope, offer.hash());
        let acceptance = GrantAcceptance::sign(
            &offer,
            &delegate.authority,
            &delegate_authority,
            Some(&delegate.persona),
            later(60),
        );
        let future = Grant {
            offer,
            grantor_signature,
            acceptance,
        };
        assert_eq!(
            future.verify(None, Rights::CONTROLLER, NOW),
            Err(GrantError::Expired)
        );
    }

    #[test]
    fn invitation_lifetime_is_bounded() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let mut delegate = delegate(18, Rights::READER, Suite::Classical);
        delegate.invitation.expiry = later(MAX_LIFETIME.as_secs().saturating_add(1));
        delegate.invitation.signature = delegate.authority.signing_key().sign(
            labels::INVITATION_SIGNATURE,
            &delegate.invitation.signing_bytes(),
        );

        assert_eq!(
            GrantOffer::create(
                delegate.invitation.version,
                GrantId::from_bytes([18; 16]),
                TargetScope::Drop(secrets.scope),
                Rights::READER,
                NOW,
                later(1800),
                0,
                GrantQuota::FAIR,
                &delegate.invitation,
                grantor.public(),
                NOW,
                None,
                0,
                &capabilities(&secrets, &[0]),
            )
            .unwrap_err(),
            GrantError::PolicyMismatch
        );
    }

    #[test]
    fn an_expired_invitation_cannot_install_a_preaccepted_grant() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let mut delegate = delegate(19, Rights::READER, Suite::Classical);
        delegate.invitation.expiry = later(100);
        delegate.invitation.signature = delegate.authority.signing_key().sign(
            labels::INVITATION_SIGNATURE,
            &delegate.invitation.signing_bytes(),
        );
        let grant = issue(&secrets, &grantor, &delegate, Rights::READER, 0, None);

        assert_eq!(
            grant.verify_for_authority(
                None,
                GrantAuthorityPolicy {
                    root_rights: Rights::CONTROLLER,
                    version: Version::CURRENT,
                    scope: secrets.scope,
                    attribution: AttributionMode::Audit,
                    current_epoch: 0,
                    now: later(101),
                },
            ),
            Err(GrantError::Expired)
        );
    }

    #[test]
    fn grant_records_gate_on_time_rights_and_revocation() {
        let key = SigningKey::from_seed(&SymmetricKey::new([1; 32])).verifying_key();
        let mut record = GrantRecord::root(key, key, later(3600));
        assert!(record.authorises(Rights::EDIT, NOW));
        assert!(!record.authorises(Rights::EDIT, later(7200)));
        record.revoked = true;
        assert!(!record.authorises(Rights::READ, NOW));

        let mut reader = GrantRecord::root(key, key, later(3600));
        reader.rights = Rights::READER;
        assert!(reader.authorises(Rights::READ, NOW));
        assert!(!reader.authorises(Rights::EDIT, NOW));
    }

    #[test]
    fn every_grant_structure_round_trips() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(13, Rights::EDITOR, Suite::Classical);
        let grant = issue(&secrets, &grantor, &delegate, Rights::EDITOR, 1, None);

        assert_eq!(
            Invitation::from_canonical(&delegate.invitation.to_canonical()).unwrap(),
            delegate.invitation
        );
        assert_eq!(
            GrantOffer::from_canonical(&grant.offer.to_canonical()).unwrap(),
            grant.offer
        );
        assert_eq!(Grant::from_canonical(&grant.to_canonical()).unwrap(), grant);
        let record = grant.record();
        assert_eq!(
            GrantRecord::from_canonical(&record.to_canonical()).unwrap(),
            record
        );
        let capabilities = capabilities(&secrets, &[0, 2, 5]);
        assert_eq!(
            WrappedCapabilities::from_canonical(&capabilities.to_canonical()).unwrap(),
            capabilities
        );
    }

    #[test]
    fn an_empty_validity_window_is_rejected_on_decode() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = AuthoritySeed::from_secret(SymmetricKey::new([1; 32]));
        let delegate = delegate(14, Rights::READER, Suite::Classical);
        let mut grant = issue(&secrets, &grantor, &delegate, Rights::READER, 0, None);
        grant.offer.valid_until = grant.offer.valid_from;
        assert!(GrantOffer::from_canonical(&grant.offer.to_canonical()).is_err());
    }
}
