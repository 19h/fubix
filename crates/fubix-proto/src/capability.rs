//! Capabilities, capability links, and fragment handling (§10).
//!
//! # Authority-separated links
//!
//! §10.1 requires authority attenuation and requires that no interface action
//! produce a universal mutation link by default:
//!
//! ```text
//! Read Link    -> locator material + content keys
//! Control Link -> read material + a management authorization key
//! ```
//!
//! Editor authority is issued through a countersigned Grant, not by relabelling
//! or copying a Control Link.
//!
//! The separation is cryptographic rather than declarative. A Read capability
//! carries no [`AuthorityGrant`], and no derivation from the content keys
//! produces one, so a reader who inspects their own link finds nothing that the
//! server would accept as a mutation signature.
//!
//! # Fragment handling
//!
//! The capability travels in a URL fragment, and §5.1.1 is blunt about what that
//! does and does not buy. The fragment is not sent in the initial request target,
//! but it *is* visible to the executing page, to extensions, to local history, to
//! screenshots, to clipboard managers, and to whatever software carries the link
//! to its recipient — including browser-vendor cloud sync (`V-02`).
//!
//! This module implements the parts of the §10.3 algorithm that are pure:
//! validation of version, type, checksum, field lengths and suite before any
//! material is used, and a redacted rendering for display. Scrubbing the visible
//! URL, holding the value in process memory, and refusing to persist it without
//! explicit user action are the caller's obligations, and
//! [`Capability::residual_risk`] states the part that no implementation can fix.
//!
//! # Split-secret links
//!
//! §10.4: the fragment carries `S1`, a second channel carries `S2`, and
//! `K_drop = HKDF(S1 || S2)`. Neither the synchronised history copy of the URL
//! nor the second channel alone decrypts anything. It is no protection against an
//! endpoint, or against a recipient, that sees both.

use core::fmt;
use std::collections::BTreeMap;

use data_encoding::BASE64URL_NOPAD;

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{Secret, SymmetricKey, VerifyingKey, hash, random};
use crate::ids::{DropScope, GrantId, Locator};
use crate::keys::{AuthoritySeed, ContentRoot, DropRoot, LocatorKey};
use crate::labels;
use crate::rights::Rights;
use crate::suite::Version;

/// Bytes of checksum appended to an encoded capability.
const CHECKSUM_LEN: usize = 4;

/// Route prefix of a capability link fragment.
pub const FRAGMENT_PREFIX: &str = "v10/";

/// Largest number of epoch keys a single capability may carry.
pub const MAX_EPOCH_KEYS: usize = 64;

/// A capability could not be parsed or is not usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityError {
    /// The text is not a capability link fragment.
    #[error("not a capability link")]
    NotACapability,
    /// The base64url body could not be decoded.
    #[error("capability link is not valid base64url")]
    Encoding,
    /// The checksum failed; the link is truncated or corrupted.
    #[error("capability link is truncated or corrupted")]
    Checksum,
    /// The encoded structure is malformed.
    #[error("capability link is malformed: {0}")]
    Malformed(codec::CodecError),
    /// The capability needs a second secret that was not supplied.
    #[error("this link needs the second half of a split secret")]
    SplitIncomplete,
    /// The operation requires authority the capability does not carry.
    #[error("capability does not carry the required authority")]
    InsufficientAuthority,
}

/// The content-decryption material a capability conveys.
#[derive(Clone, PartialEq, Eq)]
pub enum ContentAccess {
    /// The full Drop root: every locator and every content epoch, present and future.
    Root(DropRoot),
    /// One half of a split secret; the other half arrives out of band.
    SplitHalf(SymmetricKey),
    /// An explicit epoch set. A recipient added after a rotation receives only
    /// the epochs their Grant names, which is the future-key redaction of §13.5.
    Scoped {
        /// Address derivation for the Drop's objects.
        locator_key: LocatorKey,
        /// The content keys this holder may use, by epoch.
        epochs: BTreeMap<u32, SymmetricKey>,
    },
}

impl ContentAccess {
    /// Completes a split capability with its second half.
    pub fn complete(&self, second: &SymmetricKey) -> Result<Self, CapabilityError> {
        match self {
            Self::SplitHalf(first) => Ok(Self::Root(DropRoot::from_split(first, second))),
            _ => Err(CapabilityError::SplitIncomplete),
        }
    }

    /// Whether the capability is usable without a second channel.
    pub const fn is_complete(&self) -> bool {
        !matches!(self, Self::SplitHalf(_))
    }

    /// The locator-derivation key, if the capability is complete.
    pub fn locator_key(&self) -> Result<LocatorKey, CapabilityError> {
        match self {
            Self::Root(root) => Ok(root.locator_key()),
            Self::Scoped { locator_key, .. } => Ok(locator_key.clone()),
            Self::SplitHalf(_) => Err(CapabilityError::SplitIncomplete),
        }
    }

    /// The content key for `epoch`, if this capability may read it.
    pub fn epoch_key(&self, epoch: u32) -> Result<SymmetricKey, CapabilityError> {
        match self {
            Self::Root(root) => Ok(root.epoch_key(epoch)),
            Self::Scoped { epochs, .. } => epochs
                .get(&epoch)
                .cloned()
                .ok_or(CapabilityError::InsufficientAuthority),
            Self::SplitHalf(_) => Err(CapabilityError::SplitIncomplete),
        }
    }

    /// The content root, if this capability holds the whole Drop.
    pub fn content_root(&self) -> Option<ContentRoot> {
        match self {
            Self::Root(root) => Some(root.content_root()),
            _ => None,
        }
    }

    /// The Head object's address, if the capability is complete.
    pub fn head_locator(&self) -> Result<Locator, CapabilityError> {
        self.locator_key().map(|key| key.head())
    }

    const fn tag(&self) -> u64 {
        match self {
            Self::Root(_) => 1,
            Self::SplitHalf(_) => 2,
            Self::Scoped { .. } => 3,
        }
    }
}

impl fmt::Debug for ContentAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root(_) => f.write_str("ContentAccess::Root(redacted)"),
            Self::SplitHalf(_) => f.write_str("ContentAccess::SplitHalf(redacted)"),
            Self::Scoped { epochs, .. } => f
                .debug_struct("ContentAccess::Scoped")
                .field("epochs", &epochs.keys().collect::<Vec<_>>())
                .finish(),
        }
    }
}

/// The server-authorization material a capability conveys.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorityGrant {
    /// The Grant this key acts under; also its revocation handle.
    pub grant: GrantId,
    /// The signing seed for request authorization.
    pub seed: AuthoritySeed,
}

impl fmt::Debug for AuthorityGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorityGrant")
            .field("grant", &self.grant)
            .field("public", &self.seed.public())
            .finish()
    }
}

/// The named authority tier of a capability, for the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Decrypt only.
    Read,
    /// Decrypt, and append or select revisions.
    Edit,
    /// Management authority over grants, rotation, expiry, visibility, and purge.
    Control,
}

impl Tier {
    /// The tier implied by a rights bitmap.
    pub const fn of(rights: Rights) -> Self {
        if rights.intersects(Rights::CONTROLLER.difference(Rights::EDITOR)) {
            Self::Control
        } else if rights.intersects(Rights::MUTATING) {
            Self::Edit
        } else {
            Self::Read
        }
    }

    /// A short human-facing name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Edit => "edit",
            Self::Control => "control",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Everything needed to exercise a specific authority over one Drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Capability {
    /// Protocol version and algorithm suite.
    pub version: Version,
    /// The Drop scope nonce, needed to reproduce the Persona.
    pub scope: DropScope,
    /// Immutable trust anchor for Head authorization replay. A clean client
    /// accepts a generation-one Head only when it is signed by this exact key.
    /// Without this pin, a writer who knows the locator and content keys could
    /// substitute a fully self-consistent Drop rooted in its own authority.
    pub genesis_authority: VerifyingKey,
    /// What this holder may do. The server enforces the same set against the
    /// registered authorization key; this copy exists so the client can refuse an
    /// operation locally rather than learning about it from a rejection.
    pub rights: Rights,
    /// Content-decryption material.
    pub content: ContentAccess,
    /// Server-authorization material, absent for a read-only capability.
    pub authority: Option<AuthorityGrant>,
}

impl Capability {
    /// Builds the full capability held by the creator of a Drop.
    pub fn owner(
        version: Version,
        scope: DropScope,
        root: DropRoot,
        authority: AuthoritySeed,
    ) -> Self {
        let genesis_authority = authority.public();
        Self {
            version,
            scope,
            genesis_authority,
            rights: Rights::CONTROLLER,
            content: ContentAccess::Root(root),
            authority: Some(AuthorityGrant {
                grant: crate::ids::ROOT_GRANT_ID,
                seed: authority,
            }),
        }
    }

    /// The authority tier, for display.
    pub const fn tier(&self) -> Tier {
        Tier::of(self.rights)
    }

    /// Derives a current-state read-only capability at an observed epoch.
    ///
    /// This is the operation behind "copy read link": it drops the authorization
    /// material entirely rather than marking it unusable, so the resulting link
    /// is incapable of mutation even against a server that ignores rights.
    pub fn to_read_only(&self, current_epoch: u32) -> Result<Self, CapabilityError> {
        let locator_key = self.content.locator_key()?;
        let mut epochs = BTreeMap::new();
        match &self.content {
            ContentAccess::Root(root) => {
                epochs.insert(current_epoch, root.epoch_key(current_epoch));
            }
            ContentAccess::Scoped {
                epochs: available, ..
            } => {
                let key = available
                    .get(&current_epoch)
                    .cloned()
                    .ok_or(CapabilityError::InsufficientAuthority)?;
                epochs.insert(current_epoch, key);
            }
            ContentAccess::SplitHalf(_) => return Err(CapabilityError::SplitIncomplete),
        }
        Ok(Self {
            version: self.version,
            scope: self.scope,
            genesis_authority: self.genesis_authority,
            rights: Rights::READER,
            content: ContentAccess::Scoped {
                locator_key,
                epochs,
            },
            authority: None,
        })
    }

    /// The Head object's address.
    pub fn head_locator(&self) -> Result<Locator, CapabilityError> {
        self.content.head_locator()
    }

    /// The signing key for mutation requests, if this capability may mutate.
    pub fn signing_key(&self) -> Result<crate::crypto::SigningKey, CapabilityError> {
        self.authority
            .as_ref()
            .map(|authority| authority.seed.signing_key())
            .ok_or(CapabilityError::InsufficientAuthority)
    }

    /// Checks that this capability permits `required`.
    pub fn require(&self, required: Rights) -> Result<(), CapabilityError> {
        if self.rights.contains(required) {
            Ok(())
        } else {
            Err(CapabilityError::InsufficientAuthority)
        }
    }

    /// Encodes the capability as a link fragment.
    pub fn to_fragment(&self) -> String {
        let mut body = zeroize::Zeroizing::new(self.to_canonical());
        let checksum = hash::tagged(labels::CAPABILITY, &[&body]);
        body.extend_from_slice(&checksum.as_bytes()[..CHECKSUM_LEN]);
        format!("{FRAGMENT_PREFIX}{}", BASE64URL_NOPAD.encode(&body))
    }

    /// Encodes the capability as a full link against `origin`.
    ///
    /// §10.2: the locator never appears in the path. The initial request fetches
    /// one generic immutable shell; everything that identifies the object is
    /// parsed locally from the fragment.
    pub fn to_link(&self, origin: &str) -> String {
        format!("{}/#{}", origin.trim_end_matches('/'), self.to_fragment())
    }

    /// Parses a capability from a link fragment or a whole URL.
    ///
    /// Validation order follows §10.3: the checksum and structural bounds are
    /// checked before any field is interpreted, and the version and suite are
    /// checked before any key material is used.
    pub fn parse(text: &str) -> Result<Self, CapabilityError> {
        use subtle::ConstantTimeEq as _;

        // Maximum canonical capability (64 epoch keys + authority + metadata)
        // base64url-encoded is well under 8 KiB.
        const MAX_ENCODED_FRAGMENT_LEN: usize = 8192;
        let fragment = text.rsplit_once('#').map_or(text, |(_, tail)| tail);
        let encoded = fragment
            .strip_prefix(FRAGMENT_PREFIX)
            .ok_or(CapabilityError::NotACapability)?
            .trim();
        if encoded.len() > MAX_ENCODED_FRAGMENT_LEN {
            return Err(CapabilityError::Encoding);
        }
        let raw = zeroize::Zeroizing::new(
            BASE64URL_NOPAD
                .decode(encoded.as_bytes())
                .map_err(|_| CapabilityError::Encoding)?,
        );
        let split = raw
            .len()
            .checked_sub(CHECKSUM_LEN)
            .ok_or(CapabilityError::Checksum)?;
        let (body, checksum) = raw.split_at(split);
        let expected = hash::tagged(labels::CAPABILITY, &[body]);
        if !bool::from(checksum.ct_eq(&expected.as_bytes()[..CHECKSUM_LEN])) {
            return Err(CapabilityError::Checksum);
        }
        Self::from_canonical(body).map_err(CapabilityError::Malformed)
    }

    /// A rendering safe to log, screenshot, or show in a share sheet.
    pub fn redacted_link(&self, origin: &str) -> String {
        format!(
            "{}/#{FRAGMENT_PREFIX}<{} capability>",
            origin.trim_end_matches('/'),
            self.tier()
        )
    }

    /// The residual risk that accompanies any capability link, in plain language.
    ///
    /// §10.3 step 9 requires that this be shown at the moment a link is copied,
    /// not buried in documentation.
    pub const fn residual_risk() -> &'static str {
        "Anyone with this link can open the Drop. Browser history sync, screenshots, \
         clipboard managers, link previews, and the recipient's own device may already \
         hold a copy that cannot be recalled."
    }

    /// Generates a split-secret pair: the half to put in the link, and the half to
    /// deliver out of band.
    pub fn split_secret() -> Result<(SymmetricKey, SymmetricKey, DropRoot), random::RandomError> {
        let first = SymmetricKey::random()?;
        let second = SymmetricKey::random()?;
        let root = DropRoot::from_split(&first, &second);
        Ok((first, second, root))
    }
}

impl fmt::Debug for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Capability")
            .field("version", &self.version)
            .field("scope", &self.scope)
            .field("genesis_authority", &self.genesis_authority)
            .field("rights", &self.rights)
            .field("tier", &self.tier())
            .field("content", &self.content)
            .field("authority", &self.authority)
            .finish()
    }
}

impl Encode for Capability {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(7);
        self.version.encode(map.key(1));
        self.scope.encode(map.key(2));
        self.rights.encode(map.key(3));
        map.key(4).uint(self.content.tag());
        {
            let value = map.key(5);
            match &self.content {
                ContentAccess::Root(root) => value.bytes(root.expose()),
                ContentAccess::SplitHalf(half) => value.bytes(half.expose()),
                ContentAccess::Scoped {
                    locator_key,
                    epochs,
                } => {
                    let mut inner = value.map(2);
                    inner.key(1).bytes(locator_key.expose());
                    let mut list = inner.key(2).array(epochs.len());
                    for (epoch, key) in epochs {
                        let mut entry = list.item().map(2);
                        entry.key(1).uint(u64::from(*epoch));
                        entry.key(2).bytes(key.expose());
                        entry.finish();
                    }
                    list.finish();
                    inner.finish();
                }
            }
        }
        {
            let value = map.key(6);
            match &self.authority {
                None => value.null(),
                Some(authority) => {
                    let mut inner = value.map(2);
                    authority.grant.encode(inner.key(1));
                    inner.key(2).bytes(authority.seed.expose());
                    inner.finish();
                }
            }
        }
        self.genesis_authority.encode(map.key(7));
        map.finish();
    }
}

impl Decode for Capability {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let version = Version::decode(map.key(1)?)?;
        let scope = DropScope::decode(map.key(2)?)?;
        let rights = Rights::decode(map.key(3)?)?;
        let tag = map.key(4)?.uint()?;
        let content = {
            let value = map.key(5)?;
            match tag {
                1 => ContentAccess::Root(DropRoot::from_secret(Secret::new(
                    value.byte_array::<32>()?,
                ))),
                2 => ContentAccess::SplitHalf(Secret::new(value.byte_array::<32>()?)),
                3 => {
                    let mut inner = value.map()?;
                    let locator_key =
                        LocatorKey::from_secret(Secret::new(inner.key(1)?.byte_array::<32>()?));
                    let entries = inner.key(2)?.array(MAX_EPOCH_KEYS)?.collect(|item| {
                        let mut entry = item.map()?;
                        let epoch = entry.key(1)?.u32()?;
                        let key = Secret::new(entry.key(2)?.byte_array::<32>()?);
                        entry.end()?;
                        Ok((epoch, key))
                    })?;
                    // Canonical order: strictly ascending epochs, no duplicates.
                    if entries.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
                        return Err(codec::CodecError::Invalid(
                            "epoch keys must be strictly ascending",
                        ));
                    }
                    inner.end()?;
                    ContentAccess::Scoped {
                        locator_key,
                        epochs: entries.into_iter().collect::<BTreeMap<_, _>>(),
                    }
                }
                _ => return Err(codec::CodecError::Invalid("unknown content-access variant")),
            }
        };
        let authority = {
            let value = map.key(6)?;
            value.option(|reader| {
                let mut inner = reader.map()?;
                let grant = GrantId::decode(inner.key(1)?)?;
                let seed =
                    AuthoritySeed::from_secret(Secret::new(inner.key(2)?.byte_array::<32>()?));
                inner.end()?;
                Ok(AuthorityGrant { grant, seed })
            })?
        };
        let genesis_authority = VerifyingKey::decode(map.key(7)?)?;
        map.end()?;

        if authority.is_none() && rights.intersects(Rights::MUTATING) {
            return Err(codec::CodecError::Invalid(
                "capability claims mutating rights without authorization material",
            ));
        }
        if authority.as_ref().is_some_and(|authority| {
            authority.grant == crate::ids::ROOT_GRANT_ID
                && authority.seed.public() != genesis_authority
        }) {
            return Err(codec::CodecError::Invalid(
                "root capability does not match its pinned genesis authority",
            ));
        }
        Ok(Self {
            version,
            scope,
            genesis_authority,
            rights,
            content,
            authority,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DropSecrets;

    fn owner() -> Capability {
        let secrets = DropSecrets::generate().unwrap();
        Capability::owner(
            Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        )
    }

    #[test]
    fn owner_capability_round_trips_through_a_link() {
        let capability = owner();
        let link = capability.to_link("https://drop.example");
        assert!(link.starts_with("https://drop.example/#v10/"));
        assert_eq!(Capability::parse(&link).unwrap(), capability);
        assert_eq!(
            Capability::parse(&capability.to_fragment()).unwrap(),
            capability
        );
    }

    /// §10.2: nothing identifying the object may appear outside the fragment.
    #[test]
    fn the_link_path_contains_no_locator() {
        let capability = owner();
        let link = capability.to_link("https://drop.example");
        let (before_fragment, _) = link.split_once('#').unwrap();
        assert_eq!(before_fragment, "https://drop.example/");
        let locator = capability.head_locator().unwrap().to_base32();
        assert!(!before_fragment.contains(&locator));
    }

    /// §10.1: a read link must be incapable of mutation, not merely disallowed.
    #[test]
    fn a_read_link_carries_no_authorization_material() {
        let capability = owner();
        let reader = capability.to_read_only(1).unwrap();
        assert_eq!(reader.tier(), Tier::Read);
        assert!(reader.authority.is_none());
        assert!(reader.signing_key().is_err());
        assert_eq!(
            reader.require(Rights::EDIT),
            Err(CapabilityError::InsufficientAuthority)
        );
        // It still reads the same Head and current snapshot, but carries only
        // the selected epoch rather than an ever-growing historical key list.
        assert_eq!(
            reader.head_locator().unwrap(),
            capability.head_locator().unwrap()
        );
        assert!(reader.content.epoch_key(0).is_err());
        assert_eq!(
            reader.content.epoch_key(1).unwrap(),
            capability.content.epoch_key(1).unwrap()
        );
        assert!(
            reader.content.epoch_key(2).is_err(),
            "a read link must not retain the root"
        );
        assert!(matches!(reader.content, ContentAccess::Scoped { .. }));
        assert_eq!(
            reader.genesis_authority, capability.genesis_authority,
            "attenuation must preserve the immutable Head trust root"
        );
    }

    #[test]
    fn tiers_follow_the_rights_bitmap() {
        assert_eq!(Tier::of(Rights::READER), Tier::Read);
        assert_eq!(Tier::of(Rights::EDITOR), Tier::Edit);
        assert_eq!(Tier::of(Rights::CONTROLLER), Tier::Control);
        assert_eq!(Tier::of(Rights::DELEGATE.normalize()), Tier::Control);
    }

    #[test]
    fn a_truncated_link_is_rejected_rather_than_misparsed() {
        let link = owner().to_fragment();
        for cut in 1..24 {
            let truncated = &link[..link.len() - cut];
            assert!(
                Capability::parse(truncated).is_err(),
                "accepted truncation of {cut}"
            );
        }
    }

    #[test]
    fn a_corrupted_link_fails_the_checksum() {
        let link = owner().to_fragment();
        let mut characters: Vec<char> = link.chars().collect();
        let position = characters.len() - 8;
        characters[position] = if characters[position] == 'A' {
            'B'
        } else {
            'A'
        };
        let corrupted: String = characters.into_iter().collect();
        assert!(matches!(
            Capability::parse(&corrupted),
            Err(CapabilityError::Checksum | CapabilityError::Malformed(_))
        ));
    }

    #[test]
    fn non_capability_text_is_rejected() {
        assert_eq!(
            Capability::parse("https://drop.example/"),
            Err(CapabilityError::NotACapability)
        );
        assert_eq!(
            Capability::parse("v1/abc"),
            Err(CapabilityError::NotACapability)
        );
        assert_eq!(
            Capability::parse("v2/!!!!"),
            Err(CapabilityError::NotACapability)
        );
        assert_eq!(
            Capability::parse("v10/!!!!"),
            Err(CapabilityError::Encoding)
        );
    }

    /// §10.4: neither channel alone is sufficient.
    #[test]
    fn split_capabilities_require_the_second_channel() {
        let (first, second, root) = Capability::split_secret().unwrap();
        let capability = Capability {
            version: Version::CURRENT,
            scope: DropScope::random().unwrap(),
            genesis_authority: owner().genesis_authority,
            rights: Rights::READER,
            content: ContentAccess::SplitHalf(first),
            authority: None,
        };
        assert!(!capability.content.is_complete());
        assert_eq!(
            capability.head_locator(),
            Err(CapabilityError::SplitIncomplete)
        );
        assert_eq!(
            capability.content.epoch_key(0),
            Err(CapabilityError::SplitIncomplete)
        );

        // The link survives a round trip while still being unusable alone.
        let parsed = Capability::parse(&capability.to_fragment()).unwrap();
        let completed = parsed.content.complete(&second).unwrap();
        assert_eq!(completed.head_locator().unwrap(), root.locator_key().head());

        // The wrong second half yields a different, useless key.
        let wrong = parsed
            .content
            .complete(&SymmetricKey::new([9; 32]))
            .unwrap();
        assert_ne!(wrong.head_locator().unwrap(), root.locator_key().head());
    }

    /// §13.5: a scoped capability decrypts only the epochs it names.
    #[test]
    fn scoped_capabilities_cannot_read_epochs_they_were_not_given() {
        let secrets = DropSecrets::generate().unwrap();
        let mut epochs = BTreeMap::new();
        epochs.insert(2, secrets.root.epoch_key(2));
        epochs.insert(3, secrets.root.epoch_key(3));
        let capability = Capability {
            version: Version::CURRENT,
            scope: secrets.scope,
            genesis_authority: secrets.authority.public(),
            rights: Rights::READER,
            content: ContentAccess::Scoped {
                locator_key: secrets.root.locator_key(),
                epochs,
            },
            authority: None,
        };

        assert_eq!(
            capability.content.epoch_key(2).unwrap(),
            secrets.root.epoch_key(2)
        );
        assert_eq!(
            capability.content.epoch_key(1),
            Err(CapabilityError::InsufficientAuthority),
            "a prior epoch must not be derivable"
        );
        assert_eq!(
            capability.content.epoch_key(4),
            Err(CapabilityError::InsufficientAuthority),
            "a future epoch must not be derivable"
        );
        // It can still locate objects, which is expected: it simply cannot read them.
        assert_eq!(capability.head_locator().unwrap(), secrets.head_locator());
        assert_eq!(
            Capability::parse(&capability.to_fragment()).unwrap(),
            capability
        );
    }

    #[test]
    fn a_capability_claiming_rights_without_authority_is_rejected() {
        let mut forged = owner();
        forged.authority = None;
        // Encoding is possible; decoding must refuse the inconsistent claim.
        let fragment = forged.to_fragment();
        assert!(matches!(
            Capability::parse(&fragment),
            Err(CapabilityError::Malformed(_))
        ));
    }

    #[test]
    fn a_root_capability_cannot_name_a_different_genesis_authority() {
        let mut forged = owner();
        forged.genesis_authority = owner().genesis_authority;
        assert!(matches!(
            Capability::parse(&forged.to_fragment()),
            Err(CapabilityError::Malformed(_))
        ));
    }

    #[test]
    fn redacted_links_reveal_nothing() {
        let capability = owner();
        let redacted = capability.redacted_link("https://drop.example");
        assert!(redacted.contains("control"));
        assert!(
            !redacted.contains(
                &BASE64URL_NOPAD.encode(capability.content.locator_key().unwrap().expose())
            )
        );
        assert!(Capability::residual_risk().contains("cannot be recalled"));
    }

    #[test]
    fn epoch_key_lists_must_be_canonically_ordered() {
        let mut writer = Writer::new();
        let mut map = writer.map(6);
        Version::CURRENT.encode(map.key(1));
        DropScope::from_bytes([0; 16]).encode(map.key(2));
        Rights::READER.encode(map.key(3));
        map.key(4).uint(3);
        {
            let mut inner = map.key(5).map(2);
            inner.key(1).bytes(&[0u8; 32]);
            let mut list = inner.key(2).array(2);
            for epoch in [5u64, 1] {
                let mut entry = list.item().map(2);
                entry.key(1).uint(epoch);
                entry.key(2).bytes(&[0u8; 32]);
                entry.finish();
            }
            list.finish();
            inner.finish();
        }
        map.key(6).null();
        map.finish();
        assert!(Capability::from_canonical(&writer.into_vec()).is_err());
    }
}
