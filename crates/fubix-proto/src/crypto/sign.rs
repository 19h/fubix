//! Ed25519 (RFC 8032) signatures with mandatory domain separation.
//!
//! Signatures have distinct, domain-separated meanings
//! (§5.1.2, §14):
//!
//! * **Server request authorization** — a per-Grant key signs an opaque state
//!   transition. It proves that a scoped authorization key approved a ciphertext
//!   update, and nothing about who wrote the plaintext.
//! * **Audit attribution** — a per-Drop Persona key signs a revision *inside* the
//!   ciphertext. It is transferable pseudonymous evidence, which is why audit mode
//!   and deniable mode are mutually exclusive rather than layered.
//! * **Storage-node evidence** — a separately provisioned node identity signs
//!   destructive batch authorization, committed results, and terminal evidence.
//!
//! These go through the same primitive, but never with the same domain label and
//! never with the same key: `sign` refuses to produce a signature without a label,
//! and labels are defined in [`crate::labels`] or the versioned node protocol.
//!
//! Verification uses `verify_strict`, which rejects small-order and non-canonical
//! public keys and enforces the stricter of the two RFC 8032 cofactor equations.
//! Signature malleability would otherwise let a third party alter the bytes of an
//! authenticated object without invalidating it.

use core::fmt;

use ed25519_dalek::Signer as _;

use crate::codec::{self, Decode, Encode, Reader, Writer};

use super::hash;
use super::secret::SymmetricKey;

/// Length of an Ed25519 public key.
pub const VERIFYING_KEY_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// A signature did not verify, or a key was not a valid Ed25519 point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("signature verification failed")]
pub struct SignatureError;

/// An Ed25519 signing key.
///
/// Client keys derive from the Recovery Key hierarchy. Storage-node identities
/// use separately provisioned durable seeds and an independently pinned membership.
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    /// Derives a signing key from a 256-bit seed.
    pub fn from_seed(seed: &SymmetricKey) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed.expose()))
    }

    /// Returns the corresponding public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Signs `message` under `domain`.
    ///
    /// The signed value is `BLAKE3(domain, message)`, which fixes the signing
    /// input to 32 bytes and makes cross-protocol reuse of a signature
    /// impossible without a label collision.
    pub fn sign(&self, domain: &[u8], message: &[u8]) -> Signature {
        let prehash = hash::tagged(domain, &[message]);
        Signature(self.0.sign(prehash.as_bytes()).to_bytes())
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey({})", self.verifying_key())
    }
}

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

/// Ordering is over the encoded key bytes, so that authority lists have one
/// canonical order and a server record is byte-comparable across peers.
impl Ord for VerifyingKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.0.as_bytes().cmp(other.0.as_bytes())
    }
}

impl PartialOrd for VerifyingKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl VerifyingKey {
    /// Parses a public key, rejecting non-canonical encodings and weak keys.
    ///
    /// Small-order points are refused outright: a weak key would let anyone
    /// produce a signature that verifies, which for an authority key registered
    /// with the server is a complete authorization bypass.
    pub fn from_bytes(bytes: &[u8; VERIFYING_KEY_LEN]) -> Result<Self, SignatureError> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| SignatureError)?;
        if key.is_weak() {
            return Err(SignatureError);
        }
        Ok(Self(key))
    }

    /// Returns the encoded public key.
    pub fn to_bytes(self) -> [u8; VERIFYING_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Verifies `signature` over `message` under `domain`.
    pub fn verify(
        &self,
        domain: &[u8],
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), SignatureError> {
        let prehash = hash::tagged(domain, &[message]);
        let signature = ed25519_dalek::Signature::from_bytes(&signature.0);
        self.0
            .verify_strict(prehash.as_bytes(), &signature)
            .map_err(|_| SignatureError)
    }

    /// A short, human-facing fingerprint of the key.
    pub fn fingerprint(self) -> hash::Digest {
        hash::tagged(crate::labels::KEY_FINGERPRINT, &[&self.to_bytes()])
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({self})")
    }
}

impl fmt::Display for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&codec::hex(&self.to_bytes()))
    }
}

impl Encode for VerifyingKey {
    fn encode(&self, writer: &mut Writer) {
        writer.bytes(&self.to_bytes());
    }
}

impl Decode for VerifyingKey {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let bytes = reader.byte_array::<VERIFYING_KEY_LEN>()?;
        Self::from_bytes(&bytes)
            .map_err(|_| codec::CodecError::Invalid("not a valid Ed25519 public key"))
    }
}

/// A detached Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl Signature {
    /// Wraps raw signature bytes.
    pub const fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw signature bytes.
    pub const fn to_bytes(self) -> [u8; SIGNATURE_LEN] {
        self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Signature({}…)",
            codec::hex(self.0.get(..8).unwrap_or_default())
        )
    }
}

impl Encode for Signature {
    fn encode(&self, writer: &mut Writer) {
        writer.bytes(&self.0);
    }
}

impl Decode for Signature {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        reader.byte_array::<SIGNATURE_LEN>().map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_seed(&SymmetricKey::new([byte; 32]))
    }

    #[test]
    fn sign_and_verify() {
        let key = signing_key(1);
        let signature = key.sign(b"domain", b"message");
        key.verifying_key()
            .verify(b"domain", b"message", &signature)
            .unwrap();
    }

    #[test]
    fn a_different_domain_does_not_verify() {
        let key = signing_key(1);
        let signature = key.sign(b"domain-a", b"message");
        assert_eq!(
            key.verifying_key()
                .verify(b"domain-b", b"message", &signature),
            Err(SignatureError)
        );
    }

    #[test]
    fn a_different_message_does_not_verify() {
        let key = signing_key(1);
        let signature = key.sign(b"domain", b"message");
        assert_eq!(
            key.verifying_key()
                .verify(b"domain", b"messagf", &signature),
            Err(SignatureError)
        );
    }

    #[test]
    fn a_different_key_does_not_verify() {
        let signature = signing_key(1).sign(b"domain", b"message");
        assert_eq!(
            signing_key(2)
                .verifying_key()
                .verify(b"domain", b"message", &signature),
            Err(SignatureError)
        );
    }

    #[test]
    fn weak_public_keys_are_rejected() {
        // The identity element and the other small-order points on Curve25519.
        let weak: [[u8; 32]; 2] = [
            [0u8; 32],
            [
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
        ];
        for bytes in weak {
            assert_eq!(VerifyingKey::from_bytes(&bytes), Err(SignatureError));
        }
    }

    #[test]
    fn keys_and_signatures_round_trip_through_the_codec() {
        let key = signing_key(9);
        let verifying = key.verifying_key();
        assert_eq!(
            VerifyingKey::from_canonical(&verifying.to_canonical()).unwrap(),
            verifying
        );
        let signature = key.sign(b"d", b"m");
        assert_eq!(
            Signature::from_canonical(&signature.to_canonical()).unwrap(),
            signature
        );
    }

    #[test]
    fn derivation_is_deterministic() {
        assert_eq!(
            signing_key(4).verifying_key(),
            signing_key(4).verifying_key()
        );
        assert_ne!(
            signing_key(4).verifying_key(),
            signing_key(5).verifying_key()
        );
    }
}
