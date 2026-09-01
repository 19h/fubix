//! Issuing, accepting, and installing Grants (§15).
//!
//! The flow has three steps and each is a distinct cryptographic act:
//!
//! ```text
//! 1. invite       delegate generates keys, signs an Invitation with its own
//!                 authorization key, and hands it over out of band
//! 2. offer        grantor seals content material to the Invitation's HPKE key
//!                 and signs the canonical offer with its installed API key
//! 3. countersign  delegate verifies the offer, signs its acceptance, and only
//!                 then holds a usable capability
//! ```
//!
//! The delegate generates its own authorization keypair, so the grantor creates
//! authority for the delegate without ever holding a copy of it. §6.2.10 records
//! what happens without step 1's signature — anyone could mint a Grant naming any
//! sender — and §6.2.13 records what happens without step 3: "Countersign"
//! becomes a product word with no cryptography behind it.
//!
//! The out-of-band channel matters. An Invitation is not secret, but an attacker
//! who substitutes their own Invitation for the delegate's receives the Grant
//! instead. The interface must present the Invitation's fingerprint for
//! comparison, exactly as it presents a Sigil.

use std::collections::BTreeMap;

use fubix_proto::capability::{AuthorityGrant, Capability, ContentAccess};
use fubix_proto::crypto::{Signature, SymmetricKey, VerifyingKey, hpke, kdf};
use fubix_proto::ids::{GrantId, InvitationId};
use fubix_proto::keys::{AuthoritySeed, PersonaKeys};
use fubix_proto::objects::{
    AttributionMode, Grant, GrantAcceptance, GrantOffer, GrantQuota, GrantRecord, Invitation,
    TargetScope, WrappedCapabilities,
};
use fubix_proto::rights::Rights;
use fubix_proto::sigil::Sigil;
use fubix_proto::suite::{Suite, Version};
use fubix_proto::time::Timestamp;

use crate::error::{ClientError, Result};

/// The delegate's side of a Grant: the secrets behind an Invitation.
///
/// Every key is derived from the device root and the invitation identifier, so an
/// Invitation issued before a device is wiped is still openable after recovery.
/// An in-flight Grant is not stranded by losing local state.
#[derive(Debug)]
pub struct Delegate {
    /// The Invitation to hand to the grantor.
    pub invitation: Invitation,
    hpke_private: hpke::PrivateKey,
    authority: AuthoritySeed,
}

impl Delegate {
    /// Creates and signs an Invitation.
    pub fn invite(
        device_root: &SymmetricKey,
        invitation_id: InvitationId,
        suite: Suite,
        requested_rights: Rights,
        expiry: Timestamp,
        note: impl Into<String>,
    ) -> Self {
        let (hpke_private, hpke_public, authority) =
            Invitation::derive_keys(device_root, invitation_id, suite);
        let invitation = Invitation::create(
            Version::with_suite(suite),
            invitation_id,
            hpke_public,
            &authority,
            requested_rights,
            expiry,
            note,
        );
        Self {
            invitation,
            hpke_private,
            authority,
        }
    }

    /// A locally rendered fingerprint of this Invitation, for out-of-band comparison.
    ///
    /// The grantor and the delegate read this to each other. It is what stops an
    /// attacker from substituting their own Invitation and receiving the Grant.
    pub fn fingerprint(&self) -> Sigil {
        Sigil::from_seed_bytes(&self.invitation.api_public_key.to_bytes())
    }

    /// Opens an offer's sealed capabilities without accepting it.
    ///
    /// A delegate needs the Drop's scope nonce before it can derive the Persona
    /// it will sign the acceptance with — the Persona is per-Drop by design
    /// (§12) — so inspection and acceptance are two steps rather than one.
    pub fn inspect(&self, offer: &GrantOffer) -> Result<WrappedCapabilities> {
        offer
            .unwrap_capabilities(&self.hpke_private)
            .map_err(ClientError::from)
    }

    /// Verifies an offer and countersigns it, yielding the Grant and a usable
    /// capability.
    ///
    /// The offer's signature, its rights, its validity window, and the
    /// capabilities it seals are all checked *before* anything is accepted. A
    /// delegate that stores first and verifies later has already accepted.
    pub fn countersign(
        &self,
        offer: GrantOffer,
        grantor_signature: Signature,
        root_rights: Rights,
        now: Timestamp,
        persona: &PersonaKeys,
    ) -> Result<(Grant, Capability)> {
        self.countersign_inner(offer, grantor_signature, None, root_rights, now, persona)
    }

    /// Verifies and accepts an offer descended from `parent`.
    pub fn countersign_subgrant(
        &self,
        offer: GrantOffer,
        grantor_signature: Signature,
        parent: &Grant,
        now: Timestamp,
        persona: &PersonaKeys,
    ) -> Result<(Grant, Capability)> {
        self.countersign_inner(
            offer,
            grantor_signature,
            Some(parent),
            parent.offer.rights,
            now,
            persona,
        )
    }

    fn countersign_inner(
        &self,
        offer: GrantOffer,
        grantor_signature: Signature,
        parent: Option<&Grant>,
        root_rights: Rights,
        now: Timestamp,
        persona: &PersonaKeys,
    ) -> Result<(Grant, Capability)> {
        if offer.invitation != self.invitation || offer.version != self.invitation.version {
            return Err(ClientError::Verification(
                "this offer was not made to this invitation".into(),
            ));
        }
        self.invitation.verify(now)?;

        let capabilities = offer.unwrap_capabilities(&self.hpke_private)?;
        let delegate_authority = self.scoped_authority(capabilities.scope, offer.hash());
        let content_persona =
            (offer.attribution == AttributionMode::Audit).then_some(persona.signing_key());
        let acceptance = GrantAcceptance::sign(
            &offer,
            &self.authority,
            &delegate_authority,
            content_persona,
            now,
        );
        let grant = Grant {
            offer,
            grantor_signature,
            acceptance,
        };
        grant.verify(parent, root_rights, now)?;

        let capability = capability_from(&grant, &capabilities, &delegate_authority)?;
        Ok((grant, capability))
    }

    /// The delegate's authorization identity.
    pub const fn authority(&self) -> &AuthoritySeed {
        &self.authority
    }

    fn scoped_authority(
        &self,
        scope: fubix_proto::ids::DropScope,
        offer: fubix_proto::crypto::Digest,
    ) -> AuthoritySeed {
        let root = SymmetricKey::new(*self.authority.expose());
        let seed = kdf::derive::<32>(
            &root,
            &[
                fubix_proto::labels::DELEGATE_API_SEED,
                scope.as_bytes(),
                offer.as_bytes(),
            ],
        );
        AuthoritySeed::from_secret(seed)
    }
}

/// Builds the capability a delegate holds after countersigning.
fn capability_from(
    grant: &Grant,
    capabilities: &WrappedCapabilities,
    authority: &AuthoritySeed,
) -> Result<Capability> {
    let epochs: BTreeMap<u32, SymmetricKey> = capabilities.epochs.clone();
    if epochs.is_empty() && grant.offer.rights.contains(Rights::READ) {
        return Err(ClientError::Verification(
            "the grant claims read authority but carries no content key".into(),
        ));
    }
    Ok(Capability {
        version: grant.offer.version,
        scope: capabilities.scope,
        genesis_authority: capabilities.genesis_authority,
        rights: grant.offer.rights,
        content: ContentAccess::Scoped {
            locator_key: capabilities.locator_key.clone(),
            epochs,
        },
        authority: Some(AuthorityGrant {
            grant: grant.offer.grant_id,
            seed: AuthoritySeed::from_secret(SymmetricKey::new(*authority.expose())),
        }),
    })
}

/// What a grantor is offering.
#[derive(Debug, Clone)]
pub struct OfferTerms {
    /// Exactly what the delegate may do.
    pub rights: Rights,
    /// Not valid before.
    pub valid_from: Timestamp,
    /// Not valid at or after. Clamped to the Drop's expiry by the caller.
    pub valid_until: Timestamp,
    /// How many further levels of delegation this Grant permits.
    pub max_delegation_depth: u8,
    /// Per-Grant total and operation-class resource ceilings.
    pub quota: GrantQuota,
    /// Which content epochs the delegate may read.
    ///
    /// An explicit set, never a root: a delegate added after a rotation receives
    /// only the epochs named here, and no derivation from them reaches another
    /// (§13.5).
    pub epochs: Vec<u32>,
}

impl OfferTerms {
    /// Read-only terms covering the current epoch.
    pub fn read_only(valid_until: Timestamp, epoch: u32) -> Self {
        Self {
            rights: Rights::READER,
            valid_from: Timestamp::EPOCH,
            valid_until,
            max_delegation_depth: 0,
            quota: GrantQuota::FAIR,
            epochs: vec![epoch],
        }
    }

    /// Editor terms covering the current epoch.
    pub fn editor(valid_until: Timestamp, epoch: u32) -> Self {
        Self {
            rights: Rights::EDITOR,
            valid_from: Timestamp::EPOCH,
            valid_until,
            max_delegation_depth: 0,
            quota: GrantQuota::FAIR,
            epochs: vec![epoch],
        }
    }
}

/// Assembles and signs a Grant offer.
///
/// `available` is the grantor's own rights: the offer is attenuated to them, so a
/// grantor cannot delegate authority it does not hold (`R-GRANT-02`).
#[expect(
    clippy::too_many_arguments,
    reason = "a Grant offer binds eight independent terms"
)]
pub fn make_offer(
    version: Version,
    grant_id: GrantId,
    scope: fubix_proto::ids::DropScope,
    genesis_authority: VerifyingKey,
    locator_key: &fubix_proto::keys::LocatorKey,
    epoch_keys: &BTreeMap<u32, SymmetricKey>,
    attribution: AttributionMode,
    invitation: &Invitation,
    terms: &OfferTerms,
    available: Rights,
    content_key_epoch: u32,
    grantor_authority: &AuthoritySeed,
    now: Timestamp,
) -> Result<(GrantOffer, Signature)> {
    make_offer_inner(
        version,
        grant_id,
        scope,
        genesis_authority,
        locator_key,
        epoch_keys,
        attribution,
        invitation,
        terms,
        available,
        content_key_epoch,
        grantor_authority,
        now,
        None,
    )
}

/// Assembles a nested Grant offer bound to its fully verified parent Grant.
#[expect(
    clippy::too_many_arguments,
    reason = "a nested Grant binds its complete parent and terms"
)]
pub fn make_suboffer(
    version: Version,
    grant_id: GrantId,
    scope: fubix_proto::ids::DropScope,
    genesis_authority: VerifyingKey,
    locator_key: &fubix_proto::keys::LocatorKey,
    epoch_keys: &BTreeMap<u32, SymmetricKey>,
    attribution: AttributionMode,
    invitation: &Invitation,
    terms: &OfferTerms,
    available: Rights,
    content_key_epoch: u32,
    grantor_authority: &AuthoritySeed,
    now: Timestamp,
    parent: &Grant,
) -> Result<(GrantOffer, Signature)> {
    if version != parent.offer.version
        || parent.record().grant_id == grant_id
        || parent.offer.target != TargetScope::Drop(scope)
        || parent.offer.attribution != attribution
        || parent.acceptance.delegate_api_public_key != grantor_authority.public()
        || !parent.offer.rights.contains(Rights::DELEGATE)
        || parent.offer.max_delegation_depth == 0
        || now < parent.offer.valid_from
        || now.is_at_or_after(parent.offer.valid_until)
        || terms.valid_from < parent.offer.valid_from
        || terms.valid_until > parent.offer.valid_until
        || terms.max_delegation_depth > parent.offer.max_delegation_depth.saturating_sub(1)
        || content_key_epoch < parent.offer.content_key_epoch
        || !parent.offer.quota.attenuates_to(terms.quota)
    {
        return Err(ClientError::Verification(
            "nested Grant exceeds its verified parent's scope or resource quota".into(),
        ));
    }
    make_offer_inner(
        version,
        grant_id,
        scope,
        genesis_authority,
        locator_key,
        epoch_keys,
        attribution,
        invitation,
        terms,
        available,
        content_key_epoch,
        grantor_authority,
        now,
        Some(parent),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "a Grant offer binds its full policy"
)]
fn make_offer_inner(
    version: Version,
    grant_id: GrantId,
    scope: fubix_proto::ids::DropScope,
    genesis_authority: VerifyingKey,
    locator_key: &fubix_proto::keys::LocatorKey,
    epoch_keys: &BTreeMap<u32, SymmetricKey>,
    attribution: AttributionMode,
    invitation: &Invitation,
    terms: &OfferTerms,
    available: Rights,
    content_key_epoch: u32,
    grantor_authority: &AuthoritySeed,
    now: Timestamp,
    parent: Option<&Grant>,
) -> Result<(GrantOffer, Signature)> {
    invitation.verify(now)?;

    let rights = available.attenuate(terms.rights);
    if rights.is_empty() {
        return Err(ClientError::Unauthorized);
    }

    let mut epochs = BTreeMap::new();
    for epoch in &terms.epochs {
        let key = epoch_keys
            .get(epoch)
            .ok_or_else(|| ClientError::Verification("no key for a requested epoch".into()))?;
        epochs.insert(*epoch, key.clone());
    }

    let capabilities = WrappedCapabilities {
        scope,
        genesis_authority,
        locator_key: locator_key.clone(),
        epochs,
        attribution,
    };
    let offer = GrantOffer::create(
        version,
        grant_id,
        TargetScope::Drop(scope),
        rights,
        terms.valid_from,
        terms.valid_until,
        terms.max_delegation_depth,
        terms.quota,
        invitation,
        grantor_authority.public(),
        now,
        parent.map(Grant::hash),
        content_key_epoch,
        &capabilities,
    )?;
    let signature = grantor_authority.signing_key().sign(
        fubix_proto::labels::GRANT_OFFER_SIGNATURE,
        &fubix_proto::codec::Encode::to_canonical(&offer),
    );
    Ok((offer, signature))
}

/// The Head record for a completed Grant.
pub fn record_of(grant: &Grant) -> GrantRecord {
    grant.record()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fubix_proto::keys::DropSecrets;

    const NOW: Timestamp = Timestamp::from_secs(1_700_000_000);

    fn later(seconds: u64) -> Timestamp {
        Timestamp::from_secs(NOW.as_secs() + seconds)
    }

    fn delegate(seed: u8, rights: Rights, suite: Suite) -> Delegate {
        Delegate::invite(
            &SymmetricKey::new([seed; 32]),
            InvitationId::from_bytes([seed; 16]),
            suite,
            rights,
            later(3600),
            "please add me",
        )
    }

    fn issue(
        secrets: &DropSecrets,
        _grantor: &PersonaKeys,
        delegate: &Delegate,
        terms: &OfferTerms,
        available: Rights,
    ) -> Result<(Grant, Capability)> {
        let mut epoch_keys = BTreeMap::new();
        for epoch in &terms.epochs {
            epoch_keys.insert(*epoch, secrets.root.epoch_key(*epoch));
        }
        let (offer, signature) = make_offer(
            Version::with_suite(delegate.invitation.version.suite),
            GrantId::from_bytes([7; 16]),
            secrets.scope,
            secrets.authority.public(),
            &secrets.root.locator_key(),
            &epoch_keys,
            AttributionMode::Audit,
            &delegate.invitation,
            terms,
            available,
            0,
            &secrets.authority,
            NOW,
        )?;
        let persona = PersonaKeys::from_seed(SymmetricKey::new([77; 32]));
        delegate.countersign(offer, signature, available, NOW, &persona)
    }

    #[test]
    fn a_countersigned_grant_yields_a_working_capability() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = PersonaKeys::from_seed(SymmetricKey::new([1; 32]));
        let delegate = delegate(2, Rights::EDITOR, Suite::Classical);
        let terms = OfferTerms::editor(later(1800), 0);

        let (grant, capability) =
            issue(&secrets, &grantor, &delegate, &terms, Rights::CONTROLLER).unwrap();

        assert_eq!(capability.rights, Rights::EDITOR);
        assert_eq!(capability.scope, secrets.scope);
        assert_eq!(capability.genesis_authority, secrets.authority.public());
        assert_eq!(capability.head_locator().unwrap(), secrets.head_locator());
        assert_eq!(
            capability.content.epoch_key(0).unwrap(),
            secrets.root.epoch_key(0)
        );
        assert_eq!(grant.record().grant_id, GrantId::from_bytes([7; 16]));

        // The delegate holds its own authorization key, and it is not the grantor's.
        let authority = capability.authority.as_ref().unwrap();
        assert_ne!(authority.seed.public(), delegate.invitation.api_public_key);
        assert_ne!(authority.seed.public(), secrets.authority.public());
    }

    /// §13.5: a delegate receives only the epochs it was granted.
    #[test]
    fn a_delegate_receives_only_the_named_epochs() {
        let secrets = DropSecrets::generate().unwrap();
        let delegate = delegate(3, Rights::READER, Suite::Classical);
        let mut terms = OfferTerms::read_only(later(1800), 2);
        terms.epochs = vec![2];

        let mut epoch_keys = BTreeMap::new();
        for epoch in [0u32, 1, 2] {
            epoch_keys.insert(epoch, secrets.root.epoch_key(epoch));
        }
        let (offer, signature) = make_offer(
            Version::CURRENT,
            GrantId::from_bytes([8; 16]),
            secrets.scope,
            secrets.authority.public(),
            &secrets.root.locator_key(),
            &epoch_keys,
            AttributionMode::Audit,
            &delegate.invitation,
            &terms,
            Rights::CONTROLLER,
            2,
            &secrets.authority,
            NOW,
        )
        .unwrap();
        let persona = PersonaKeys::from_seed(SymmetricKey::new([78; 32]));
        let (_, capability) = delegate
            .countersign(offer, signature, Rights::CONTROLLER, NOW, &persona)
            .unwrap();

        assert!(capability.content.epoch_key(2).is_ok());
        assert!(
            capability.content.epoch_key(1).is_err(),
            "a prior epoch must not be reachable"
        );
        assert!(
            capability.content.epoch_key(3).is_err(),
            "a future epoch must not be reachable"
        );
    }

    #[test]
    fn nested_delegation_completes_the_full_client_flow() {
        let secrets = DropSecrets::generate().unwrap();
        let root_persona = PersonaKeys::from_seed(SymmetricKey::new([1; 32]));
        let parent_delegate = delegate(21, Rights::EDITOR | Rights::DELEGATE, Suite::Classical);
        let parent_terms = OfferTerms {
            quota: GrantQuota::FAIR,
            rights: Rights::EDITOR | Rights::DELEGATE,
            valid_from: Timestamp::EPOCH,
            valid_until: later(2400),
            max_delegation_depth: 2,
            epochs: vec![0],
        };
        let (parent, parent_capability) = issue(
            &secrets,
            &root_persona,
            &parent_delegate,
            &parent_terms,
            Rights::CONTROLLER,
        )
        .unwrap();

        let parent_persona = PersonaKeys::from_seed(SymmetricKey::new([77; 32]));
        assert_eq!(
            parent.acceptance.delegate_persona,
            Some(parent_persona.public())
        );
        let child_delegate = delegate(22, Rights::READER, Suite::Classical);
        let child_terms = OfferTerms::read_only(later(1800), 0);
        let mut epoch_keys = BTreeMap::new();
        epoch_keys.insert(0, parent_capability.content.epoch_key(0).unwrap());
        let mut amplified_terms = child_terms.clone();
        amplified_terms.quota = GrantQuota::CONTROLLER;
        assert!(matches!(
            make_suboffer(
                Version::CURRENT,
                GrantId::from_bytes([23; 16]),
                secrets.scope,
                parent_capability.genesis_authority,
                &secrets.root.locator_key(),
                &epoch_keys,
                AttributionMode::Audit,
                &child_delegate.invitation,
                &amplified_terms,
                parent_capability.rights,
                0,
                &parent_capability.authority.as_ref().unwrap().seed,
                NOW,
                &parent,
            ),
            Err(ClientError::Verification(_))
        ));
        let (offer, signature) = make_suboffer(
            Version::CURRENT,
            GrantId::from_bytes([22; 16]),
            secrets.scope,
            parent_capability.genesis_authority,
            &secrets.root.locator_key(),
            &epoch_keys,
            AttributionMode::Audit,
            &child_delegate.invitation,
            &child_terms,
            parent_capability.rights,
            0,
            &parent_capability.authority.as_ref().unwrap().seed,
            NOW,
            &parent,
        )
        .unwrap();
        let child_persona = PersonaKeys::from_seed(SymmetricKey::new([88; 32]));
        let (child, capability) = child_delegate
            .countersign_subgrant(offer, signature, &parent, NOW, &child_persona)
            .unwrap();

        assert_eq!(child.offer.parent_grant_hash, Some(parent.hash()));
        assert_eq!(capability.rights, Rights::READER);
        assert!(capability.content.epoch_key(0).is_ok());
    }

    /// `R-GRANT-02`: a grantor cannot delegate authority it does not hold.
    #[test]
    fn an_offer_is_attenuated_to_the_grantors_own_rights() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = PersonaKeys::from_seed(SymmetricKey::new([1; 32]));
        let delegate = delegate(4, Rights::CONTROLLER, Suite::Classical);
        let terms = OfferTerms {
            quota: GrantQuota::FAIR,
            rights: Rights::CONTROLLER,
            valid_from: Timestamp::EPOCH,
            valid_until: later(1800),
            max_delegation_depth: 4,
            epochs: vec![0],
        };

        // An editor tries to hand out control.
        let (_, capability) = issue(&secrets, &grantor, &delegate, &terms, Rights::EDITOR).unwrap();
        assert_eq!(capability.rights, Rights::EDITOR);
        assert!(!capability.rights.contains(Rights::DELETE));
    }

    #[test]
    fn a_grantor_with_no_overlapping_rights_cannot_offer_anything() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = PersonaKeys::from_seed(SymmetricKey::new([1; 32]));
        let delegate = delegate(5, Rights::EDITOR, Suite::Classical);
        let terms = OfferTerms {
            quota: GrantQuota::FAIR,
            rights: Rights::DELETE,
            valid_from: Timestamp::EPOCH,
            valid_until: later(1800),
            max_delegation_depth: 0,
            epochs: vec![0],
        };
        assert!(matches!(
            issue(&secrets, &grantor, &delegate, &terms, Rights::READER),
            Err(ClientError::Unauthorized)
        ));
    }

    /// §6.2.10: an offer made to a different Invitation must not be accepted.
    #[test]
    fn an_offer_for_another_invitation_is_refused() {
        let secrets = DropSecrets::generate().unwrap();
        let intended = delegate(6, Rights::READER, Suite::Classical);
        let interloper = delegate(7, Rights::READER, Suite::Classical);
        let terms = OfferTerms::read_only(later(1800), 0);

        let mut epoch_keys = BTreeMap::new();
        epoch_keys.insert(0, secrets.root.epoch_key(0));
        let (offer, signature) = make_offer(
            Version::CURRENT,
            GrantId::from_bytes([9; 16]),
            secrets.scope,
            secrets.authority.public(),
            &secrets.root.locator_key(),
            &epoch_keys,
            AttributionMode::Audit,
            &intended.invitation,
            &terms,
            Rights::CONTROLLER,
            0,
            &secrets.authority,
            NOW,
        )
        .unwrap();

        assert!(matches!(
            interloper.countersign(
                offer,
                signature,
                Rights::CONTROLLER,
                NOW,
                &PersonaKeys::from_seed(SymmetricKey::new([79; 32])),
            ),
            Err(ClientError::Verification(_))
        ));
    }

    #[test]
    fn an_expired_invitation_cannot_be_used() {
        let secrets = DropSecrets::generate().unwrap();
        let delegate = delegate(8, Rights::READER, Suite::Classical);
        let mut epoch_keys = BTreeMap::new();
        epoch_keys.insert(0, secrets.root.epoch_key(0));
        let terms = OfferTerms::read_only(later(1800), 0);
        assert!(
            make_offer(
                Version::CURRENT,
                GrantId::from_bytes([9; 16]),
                secrets.scope,
                secrets.authority.public(),
                &secrets.root.locator_key(),
                &epoch_keys,
                AttributionMode::Audit,
                &delegate.invitation,
                &terms,
                Rights::CONTROLLER,
                0,
                &secrets.authority,
                later(7200),
            )
            .is_err()
        );
    }

    #[test]
    fn the_post_quantum_suite_completes_the_same_flow() {
        let secrets = DropSecrets::generate().unwrap();
        let grantor = PersonaKeys::from_seed(SymmetricKey::new([1; 32]));
        let delegate = delegate(9, Rights::READER, Suite::Hybrid);
        let terms = OfferTerms::read_only(later(1800), 0);
        let (_, capability) =
            issue(&secrets, &grantor, &delegate, &terms, Rights::CONTROLLER).unwrap();
        assert!(capability.version.suite.is_post_quantum());
        assert_eq!(
            capability.content.epoch_key(0).unwrap(),
            secrets.root.epoch_key(0)
        );
    }

    #[test]
    fn invitation_fingerprints_differ_and_are_stable() {
        let first = delegate(10, Rights::READER, Suite::Classical);
        let second = delegate(11, Rights::READER, Suite::Classical);
        assert_eq!(first.fingerprint().label(), first.fingerprint().label());
        assert_ne!(first.fingerprint().label(), second.fingerprint().label());
    }
}
