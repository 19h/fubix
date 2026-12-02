//! The key hierarchy: Recovery Key, root keys, per-Drop material, Personas.
//!
//! # The root (§8)
//!
//! ```text
//! R                <- 256 random bits, the Recovery Key
//! PRK              = HKDF-Extract(salt = "drop-root-v10", IKM = R)
//! K_catalog        = HKDF-Expand(PRK, "catalog-aead-v10",    32)
//! K_locator        = HKDF-Expand(PRK, "catalog-locator-v10", 32)
//! K_persona_root   = HKDF-Expand(PRK, "persona-root-v10",    32)
//! K_device_root    = HKDF-Expand(PRK, "device-grants-v10",   32)
//! K_check          = HKDF-Expand(PRK, "recovery-check-v10",  32)
//! ```
//!
//! The eight rules attached to that derivation in §8 are enforced by the *shape*
//! of this module, not by convention:
//!
//! 1. `R` is never transmitted — [`RecoveryKey`] has no wire encoding; only
//!    [`crate::recovery`] can render it, and only for the user's own eyes.
//! 2. `R` never appears in a shared Drop URL — [`crate::capability`] cannot be
//!    constructed from a `RecoveryKey`.
//! 3. `R` is never a direct encryption, MAC, or signing key — the only method
//!    that consumes it is [`RecoveryKey::roots`].
//! 4. No value derived globally from `R` is sent to the server — `K_check` exists
//!    solely to compare a re-entered Recovery Key against local state.
//! 5. Every Drop receives independent random content and authorization material —
//!    [`DropSecrets::generate`] draws from the CSPRNG; nothing about a Drop is
//!    derived from `R` except its Persona.
//! 6. Every protocol object carries an authenticated version and suite.
//! 7. Recovery input is checksummed locally before network access.
//! 8. A user phrase may wrap `R` locally, but never replaces it.
//!
//! # Why Drop material is random rather than derived
//!
//! Deriving a Drop's content key from `R` would make every Drop recoverable from
//! the Recovery Key alone, which sounds attractive and is a mistake. It would
//! mean an Ephemeral Drop (Profile E, which has no Recovery Key at all) needed a
//! second code path, and it would make the Shelf catalog redundant rather than
//! authoritative. Random per-Drop material gives one code path for all four
//! product profiles, satisfies §8 rule 5 literally, and keeps the catalog the
//! single place where "which Drops are mine" is recorded.
//!
//! The Persona is the deliberate exception: §12 specifies it as
//! `HKDF-Expand(K_persona_root, "drop-persona-v10" || D, 32)` so that a recovered
//! Shelf reproduces the same signing identity, and therefore the same Sigil, that
//! collaborators already recognise.

use core::fmt;

use crate::crypto::{Digest, Secret, SigningKey, SymmetricKey, VerifyingKey, hash, kdf, random};
use crate::ids::{DropScope, Locator};
use crate::labels;
use zeroize::Zeroizing;

/// The client-owned 256-bit root secret.
///
/// Losing it is final; that is a product decision (§7.2, §7.3) rather than a
/// recoverable error, and the interface is required to say so before the value
/// is ever generated.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryKey(SymmetricKey);

impl RecoveryKey {
    /// Generates a Recovery Key from the operating-system CSPRNG.
    pub fn generate() -> Result<Self, random::RandomError> {
        SymmetricKey::random().map(Self)
    }

    /// Wraps existing root material, for import from a checksummed encoding.
    pub fn from_secret(secret: SymmetricKey) -> Self {
        Self(secret)
    }

    /// Borrows the raw root bytes.
    ///
    /// The only sanctioned callers are the encoder in [`crate::recovery`] and the
    /// local wrapping routines; nothing may send this value anywhere.
    pub fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }

    /// Derives the root key set.
    pub fn roots(&self) -> RootKeys {
        let prk = kdf::extract(labels::ROOT_EXTRACT_SALT, self.0.expose_slice());
        RootKeys {
            catalog: kdf::expand::<32>(&prk, &[labels::CATALOG_AEAD]),
            locator: kdf::expand::<32>(&prk, &[labels::CATALOG_LOCATOR]),
            persona_root: kdf::expand::<32>(&prk, &[labels::PERSONA_ROOT]),
            device_root: kdf::expand::<32>(&prk, &[labels::DEVICE_ROOT]),
            check: kdf::expand::<32>(&prk, &[labels::RECOVERY_CHECK_ROOT]),
        }
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey(redacted)")
    }
}

/// The five root keys of §8.
///
/// This type has no wire encoding and no path to the network. It is produced on
/// demand from a [`RecoveryKey`] and dropped as soon as the operation that needed
/// it completes.
#[derive(Clone)]
pub struct RootKeys {
    /// Catalog content-encryption root.
    pub catalog: SymmetricKey,
    /// Catalog locator-derivation root.
    pub locator: SymmetricKey,
    /// Persona-derivation root.
    pub persona_root: SymmetricKey,
    /// Device-grant wrapping root.
    pub device_root: SymmetricKey,
    /// Local recovery self-check root.
    pub check: SymmetricKey,
}

impl RootKeys {
    /// A local verifier that a re-entered Recovery Key matches existing state.
    ///
    /// Stored beside the encrypted Shelf and compared on unlock. It is derived
    /// from `K_check`, is never transmitted, and reveals nothing about `R` to
    /// anyone who does not already hold the local state.
    pub fn check_value(&self) -> Digest {
        hash::tagged(labels::RECOVERY_CHECK_VALUE, &[self.check.expose_slice()])
    }

    /// Derives the Persona key for one Drop scope, per §12.
    pub fn persona(&self, scope: DropScope) -> PersonaKeys {
        let seed = kdf::derive::<32>(
            &self.persona_root,
            &[labels::DROP_PERSONA, scope.as_bytes()],
        );
        PersonaKeys::from_seed(seed)
    }
}

impl fmt::Debug for RootKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootKeys(redacted)")
    }
}

/// A per-Drop pseudonymous signing identity (§12).
///
/// Personas are scoped to one Drop by default. A user may deliberately reuse one
/// across a continuity group, and the interface is required to state the
/// consequence at that moment: anyone who can decrypt two such Drops can link
/// them (`R-ID-03`).
pub struct PersonaKeys {
    signing: SigningKey,
}

impl PersonaKeys {
    /// Builds a Persona from a 256-bit seed.
    ///
    /// The seed is taken by value so that it is zeroized when this call returns,
    /// rather than left alive in the caller's frame.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "by-value transfers ownership for zeroization"
    )]
    pub fn from_seed(seed: SymmetricKey) -> Self {
        Self {
            signing: SigningKey::from_seed(&seed),
        }
    }

    /// Generates a Persona with no relationship to any root, for Profile E.
    pub fn generate() -> Result<Self, random::RandomError> {
        SymmetricKey::random().map(Self::from_seed)
    }

    /// The signing key. Signatures it produces are transferable evidence, and are
    /// therefore confined to audit mode (§14.1).
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// The public Persona value, which appears inside encrypted revisions only.
    pub fn public(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
}

impl fmt::Debug for PersonaKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PersonaKeys({})", self.public())
    }
}

/// The per-Drop root secret, written `K_drop`.
///
/// Holding it confers the ability to derive every locator and every content
/// epoch key of a Drop, past and future. It is therefore the material behind a
/// Read *or* Edit link, and it is deliberately *not* sufficient to mutate
/// anything: server authorization lives in a separate, independent key.
#[derive(Clone, PartialEq, Eq)]
pub struct DropRoot(SymmetricKey);

impl DropRoot {
    /// Generates a fresh Drop root.
    pub fn generate() -> Result<Self, random::RandomError> {
        SymmetricKey::random().map(Self)
    }

    /// Wraps existing material.
    pub fn from_secret(secret: SymmetricKey) -> Self {
        Self(secret)
    }

    /// Combines two independent halves into a Drop root (§10.4).
    ///
    /// The URL fragment carries `S1`; a second channel carries `S2`. Neither the
    /// browser-history copy of the link nor the second channel alone yields the
    /// key. This is materially stronger against cloud-synchronised URL history,
    /// and it is no protection at all against an endpoint or a recipient that
    /// observes both channels.
    pub fn from_split(first: &SymmetricKey, second: &SymmetricKey) -> Self {
        let mut ikm = Zeroizing::new([0u8; 64]);
        let (head, tail) = ikm.split_at_mut(32);
        head.copy_from_slice(first.expose());
        tail.copy_from_slice(second.expose());
        let prk = kdf::extract(labels::SPLIT_SECRET, &*ikm);
        Self(kdf::expand::<32>(&prk, &[labels::SPLIT_SECRET]))
    }

    /// Borrows the raw material, for capability serialization only.
    pub fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }

    /// The locator-derivation key shared by every reader of the Drop.
    pub fn locator_key(&self) -> LocatorKey {
        LocatorKey(kdf::derive::<32>(&self.0, &[labels::OBJECT_LOCATOR]))
    }

    /// The content root, from which every epoch key descends.
    pub fn content_root(&self) -> ContentRoot {
        ContentRoot(kdf::derive::<32>(&self.0, &[labels::DROP_CONTENT_ROOT]))
    }

    /// The content key for one epoch.
    pub fn epoch_key(&self, epoch: u32) -> SymmetricKey {
        self.content_root().epoch_key(epoch)
    }
}

impl fmt::Debug for DropRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DropRoot(redacted)")
    }
}

/// The content root of one Drop, from which per-epoch keys descend.
#[derive(Clone, PartialEq, Eq)]
pub struct ContentRoot(SymmetricKey);

impl ContentRoot {
    /// Wraps existing material.
    pub fn from_secret(secret: SymmetricKey) -> Self {
        Self(secret)
    }

    /// Borrows the raw material.
    pub fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }

    /// Derives the content key for `epoch`.
    ///
    /// Rotation increments the epoch. Because a Grant may convey individual epoch
    /// keys rather than this root, a recipient added after a rotation can be
    /// denied every prior epoch — the "future-key redaction" of §13.5. It does
    /// not, and cannot, retract plaintext a prior reader already holds.
    pub fn epoch_key(&self, epoch: u32) -> SymmetricKey {
        kdf::derive::<32>(&self.0, &[labels::CONTENT_EPOCH_KEY, &epoch.to_be_bytes()])
    }
}

impl fmt::Debug for ContentRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContentRoot(redacted)")
    }
}

/// Object-address derivation for one Drop.
///
/// Every object of a Drop lives at a locator that any reader can compute but
/// nobody else can guess. Addresses are therefore not transmitted in the Head,
/// which keeps the Head small, and the server sees a set of unrelated 32-byte
/// addresses with no derivable relationship between them.
#[derive(Clone, PartialEq, Eq)]
pub struct LocatorKey(SymmetricKey);

impl LocatorKey {
    /// Wraps existing material.
    pub fn from_secret(secret: SymmetricKey) -> Self {
        Self(secret)
    }

    /// Borrows the raw material.
    pub fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }

    /// Borrows the underlying symmetric key without copying it onto the stack.
    pub(crate) const fn as_secret(&self) -> &SymmetricKey {
        &self.0
    }

    fn locate(&self, kind: &[u8], discriminator: &[u8]) -> Locator {
        Locator::from_bytes(kdf::hmac_sha256(
            self.0.expose_slice(),
            &[kind, discriminator],
        ))
    }

    /// The address of the Drop's Head object.
    pub fn head(&self) -> Locator {
        self.locate(b"head", &[])
    }

    /// The address of one revision object, derived from its hash.
    ///
    /// Addressing by hash rather than by identifier is what makes the revision
    /// DAG walkable: a revision names its parents by hash (§13.1), so a reader
    /// that holds one revision can locate its parents without any index, and a
    /// server cannot substitute a different object at a parent's address without
    /// changing the hash that pointed there.
    pub fn revision(&self, hash: Digest) -> Locator {
        self.locate(b"revision", hash.as_bytes())
    }

    /// The address of one visibility event, derived from its hash.
    pub fn visibility(&self, hash: Digest) -> Locator {
        self.locate(b"visibility", hash.as_bytes())
    }

    /// The address of one attachment object.
    pub fn attachment(&self, digest: Digest) -> Locator {
        self.locate(b"attachment", digest.as_bytes())
    }

    /// The address of an immutable Head-transition certificate.
    pub fn transition(&self, digest: Digest) -> Locator {
        self.locate(b"head-transition", digest.as_bytes())
    }

    /// The address of one proof-carrying Head authorization.
    pub fn authorization(&self, digest: Digest) -> Locator {
        self.locate(b"head-authorization", digest.as_bytes())
    }

    /// The address of a complete countersigned Grant envelope.
    pub fn grant(&self, digest: Digest) -> Locator {
        self.locate(b"grant-envelope", digest.as_bytes())
    }
}

impl fmt::Debug for LocatorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocatorKey(redacted)")
    }
}

/// The private half of a server authorization identity.
///
/// This is the key that signs mutation requests (§16.2). It is generated
/// independently of every content key, which is the whole reason a Read
/// capability cannot be escalated into an Edit capability: a reader holds
/// material that decrypts, and no material that authorizes.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthoritySeed(SymmetricKey);

impl AuthoritySeed {
    /// Generates a fresh authorization identity.
    pub fn generate() -> Result<Self, random::RandomError> {
        SymmetricKey::random().map(Self)
    }

    /// Wraps existing material.
    pub fn from_secret(secret: SymmetricKey) -> Self {
        Self(secret)
    }

    /// Borrows the raw material, for capability serialization only.
    pub fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }

    /// The signing key used for request authorization.
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_seed(&kdf::derive::<32>(&self.0, &[labels::API_KEY_SEED]))
    }

    /// The public key the server stores and checks against.
    pub fn public(&self) -> VerifyingKey {
        self.signing_key().verifying_key()
    }
}

impl fmt::Debug for AuthoritySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthoritySeed({})", self.public())
    }
}

/// Everything the creator of a Drop holds.
pub struct DropSecrets {
    /// The per-Drop scope nonce, written `D` in §12.
    pub scope: DropScope,
    /// Content and locator material.
    pub root: DropRoot,
    /// The creator's server authorization identity.
    pub authority: AuthoritySeed,
}

impl DropSecrets {
    /// Generates independent material for a new Drop (§8 rule 5).
    pub fn generate() -> Result<Self, random::RandomError> {
        Ok(Self {
            scope: DropScope::random()?,
            root: DropRoot::generate()?,
            authority: AuthoritySeed::generate()?,
        })
    }

    /// The Head object's address.
    pub fn head_locator(&self) -> Locator {
        self.root.locator_key().head()
    }
}

impl fmt::Debug for DropSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DropSecrets")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// How much authority a device persists between sessions (§9).
///
/// The safest ordinary persisted object is a least-authority device grant, never
/// the root itself. Non-extractable platform keys reduce direct export; they do
/// not protect against hostile code running in the same origin, which can simply
/// invoke the key. The hardened profile therefore depends on an independently
/// authenticated client distribution channel, not on key storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum PersistenceLevel {
    /// Nothing is persisted; closing the client loses all authority.
    #[default]
    Ephemeral = 0,
    /// The encrypted Shelf and selected Read capabilities.
    Reader = 1,
    /// Additionally, selected per-Drop Edit grants.
    Editor = 2,
    /// Additionally, a wrapped Recovery Key requiring local user verification.
    RootEnabled = 3,
}

impl PersistenceLevel {
    /// A one-line statement of what compromise of this device state yields.
    pub const fn consequence(self) -> &'static str {
        match self {
            Self::Ephemeral => "nothing persists; closing the client loses all authority",
            Self::Reader => "compromise exposes readable Drops, not management authority",
            Self::Editor => "compromise permits scoped mutation of selected Drops",
            Self::RootEnabled => "compromise exposes the Recovery Key and every Drop it reaches",
        }
    }

    /// Whether this level may hold material that can mutate a Drop.
    pub const fn permits_mutation(self) -> bool {
        matches!(self, Self::Editor | Self::RootEnabled)
    }

    /// Wrapping key for local device state, derived from the device root.
    pub fn state_key(self, device_root: &SymmetricKey) -> SymmetricKey {
        kdf::derive::<32>(device_root, &[labels::DEVICE_STATE_KEY, &[self as u8]])
    }
}

/// Wraps a Recovery Key under a user passphrase (§8 rule 8).
///
/// Argon2id with the memory cost the caller chooses; the passphrase *wraps* the
/// random root, it does not replace it, so passphrase entropy bounds only the
/// difficulty of unwrapping a stolen local copy, never the strength of `R`.
pub fn passphrase_wrapping_key(
    passphrase: &str,
    salt: &[u8; 16],
    memory_kib: u32,
    passes: u32,
) -> Option<SymmetricKey> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(memory_kib, passes, 1, Some(32)).ok()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    // NFKD normalisation of the passphrase, so that canonically equivalent input
    // typed on different platforms unwraps the same value. §6.2.16 records the
    // interoperability failure that omitting this causes.
    let normalized = normalize_nfkd(passphrase);
    argon2
        .hash_password_into(normalized.as_bytes(), salt, &mut *out)
        .ok()?;
    let prk = Secret::new(*out);
    Some(kdf::derive::<32>(&prk, &[labels::PASSPHRASE_WRAP]))
}

/// Unicode NFKD normalisation, applied to every user-typed secret.
///
/// §6.2.16 records the failure this prevents: a passphrase that is canonically
/// equivalent but differently composed — the same characters typed on a
/// different platform, or pasted from a different editor — must unwrap the same
/// value. Leading and trailing whitespace is stripped first, because it is
/// invisible and users routinely acquire it from a copy-paste.
fn normalize_nfkd(input: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization as _;
    Zeroizing::new(input.trim().nfkd().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recovery_key(byte: u8) -> RecoveryKey {
        RecoveryKey::from_secret(SymmetricKey::new([byte; 32]))
    }

    #[test]
    fn root_derivation_is_deterministic_and_separated() {
        let roots = recovery_key(1).roots();
        let again = recovery_key(1).roots();
        assert_eq!(roots.catalog, again.catalog);
        assert_eq!(roots.check_value(), again.check_value());

        // Every root key must be distinct from every other.
        let keys = [
            &roots.catalog,
            &roots.locator,
            &roots.persona_root,
            &roots.device_root,
            &roots.check,
        ];
        for (index, left) in keys.iter().enumerate() {
            for right in keys.iter().skip(index + 1) {
                assert_ne!(left, right, "two root keys collided");
            }
        }
    }

    #[test]
    fn a_different_recovery_key_yields_a_different_hierarchy() {
        assert_ne!(
            recovery_key(1).roots().catalog,
            recovery_key(2).roots().catalog
        );
        assert_ne!(
            recovery_key(1).roots().check_value(),
            recovery_key(2).roots().check_value()
        );
    }

    /// §12: the Persona is per-Drop, and recoverable from the root plus the scope.
    #[test]
    fn personas_are_scoped_and_reproducible() {
        let roots = recovery_key(5).roots();
        let scope_a = DropScope::from_bytes([1; 16]);
        let scope_b = DropScope::from_bytes([2; 16]);
        assert_eq!(
            roots.persona(scope_a).public(),
            roots.persona(scope_a).public()
        );
        assert_ne!(
            roots.persona(scope_a).public(),
            roots.persona(scope_b).public()
        );
        // And a different root gives a different Persona for the same scope.
        assert_ne!(
            roots.persona(scope_a).public(),
            recovery_key(6).roots().persona(scope_a).public()
        );
    }

    /// `R-ID-01`, `A-04`: no two Drops expose a shared public value to the server.
    #[test]
    fn drops_share_no_material() {
        let first = DropSecrets::generate().unwrap();
        let second = DropSecrets::generate().unwrap();
        assert_ne!(first.scope, second.scope);
        assert_ne!(first.head_locator(), second.head_locator());
        assert_ne!(first.authority.public(), second.authority.public());
        assert_ne!(first.root.epoch_key(0), second.root.epoch_key(0));
    }

    /// A Read capability must not be escalatable into an Edit capability.
    #[test]
    fn content_material_does_not_yield_authorization_material() {
        let secrets = DropSecrets::generate().unwrap();
        // Everything a reader holds:
        let locator_key = secrets.root.locator_key();
        let content = secrets.root.content_root();
        // None of it equals, or derives, the authorization seed.
        assert_ne!(locator_key.expose(), secrets.authority.expose());
        assert_ne!(content.expose(), secrets.authority.expose());
        assert_ne!(secrets.root.expose(), secrets.authority.expose());
    }

    #[test]
    fn epoch_keys_are_independent_across_epochs() {
        let root = DropRoot::generate().unwrap();
        let keys: Vec<_> = (0..8).map(|epoch| root.epoch_key(epoch)).collect();
        for (index, left) in keys.iter().enumerate() {
            for right in keys.iter().skip(index + 1) {
                assert_ne!(left, right);
            }
        }
    }

    #[test]
    fn locators_are_distinct_per_object_and_per_drop() {
        let first = DropRoot::generate().unwrap().locator_key();
        let second = DropRoot::generate().unwrap().locator_key();
        let revision = Digest::from_bytes([3; 32]);
        let event = Digest::from_bytes([3; 32]);

        assert_ne!(first.head(), first.revision(revision));
        assert_ne!(first.revision(revision), first.visibility(event));
        assert_ne!(first.head(), second.head());
        assert_eq!(first.head(), first.head());
    }

    /// §10.4: neither half of a split secret is sufficient on its own.
    #[test]
    fn split_secrets_require_both_halves() {
        let first = SymmetricKey::new([1; 32]);
        let second = SymmetricKey::new([2; 32]);
        let combined = DropRoot::from_split(&first, &second);

        assert_eq!(combined, DropRoot::from_split(&first, &second));
        assert_ne!(combined, DropRoot::from_split(&second, &first));
        assert_ne!(combined.expose(), first.expose());
        assert_ne!(combined.expose(), second.expose());
        assert_ne!(
            combined,
            DropRoot::from_split(&first, &SymmetricKey::new([3; 32]))
        );
    }

    #[test]
    fn authority_keys_are_reproducible_from_their_seed() {
        let seed = AuthoritySeed::generate().unwrap();
        assert_eq!(
            seed.public(),
            AuthoritySeed::from_secret(SymmetricKey::new(*seed.expose())).public()
        );
    }

    #[test]
    fn persistence_levels_are_ordered_by_consequence() {
        assert!(!PersistenceLevel::Ephemeral.permits_mutation());
        assert!(!PersistenceLevel::Reader.permits_mutation());
        assert!(PersistenceLevel::Editor.permits_mutation());
        assert!(PersistenceLevel::RootEnabled.permits_mutation());
        assert!(PersistenceLevel::Reader < PersistenceLevel::RootEnabled);
    }

    #[test]
    fn passphrase_wrapping_is_deterministic_and_salt_dependent() {
        let salt = [7u8; 16];
        let first = passphrase_wrapping_key("correct horse", &salt, 1024, 1).unwrap();
        let again = passphrase_wrapping_key("correct horse", &salt, 1024, 1).unwrap();
        let other_salt = passphrase_wrapping_key("correct horse", &[8u8; 16], 1024, 1).unwrap();
        let other_phrase = passphrase_wrapping_key("correct horsf", &salt, 1024, 1).unwrap();
        assert_eq!(first, again);
        assert_ne!(first, other_salt);
        assert_ne!(first, other_phrase);
    }

    /// §6.2.16: canonically equivalent passphrases must unwrap the same key.
    #[test]
    fn passphrase_normalisation_is_nfkd() {
        let salt = [1u8; 16];
        // U+00C5 (composed) and U+0041 U+030A (decomposed) are canonically equal.
        let composed = passphrase_wrapping_key("\u{00C5}ngstr\u{00F6}m", &salt, 1024, 1).unwrap();
        let decomposed =
            passphrase_wrapping_key("A\u{030A}ngstro\u{0308}m", &salt, 1024, 1).unwrap();
        assert_eq!(composed, decomposed);

        // Compatibility equivalence is also folded: U+FB01 "fi" ligature.
        let ligature = passphrase_wrapping_key("of\u{FB01}ce", &salt, 1024, 1).unwrap();
        let plain = passphrase_wrapping_key("office", &salt, 1024, 1).unwrap();
        assert_eq!(ligature, plain);

        // Surrounding whitespace is invisible and must not change the key.
        assert_eq!(
            passphrase_wrapping_key("  secret\n", &salt, 1024, 1).unwrap(),
            passphrase_wrapping_key("secret", &salt, 1024, 1).unwrap()
        );
    }

    #[test]
    fn device_state_keys_differ_per_persistence_level() {
        let device_root = SymmetricKey::new([4; 32]);
        let reader = PersistenceLevel::Reader.state_key(&device_root);
        let editor = PersistenceLevel::Editor.state_key(&device_root);
        assert_ne!(reader, editor);
    }
}
