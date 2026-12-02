//! RFC 9180 Hybrid Public Key Encryption, used to deliver Grant capabilities.
//!
//! Grants are the only place in the protocol where key material must travel to a
//! party the sender cannot pre-share a symmetric key with (§15.2). HPKE base mode
//! is used, never an authenticated mode: `mode_auth` puts a sender key identifier
//! into the encapsulation, and a sender identifier at the transport layer is
//! exactly the cross-Drop linkage the identity model spends its budget avoiding.
//! Sender attribution instead lives *inside* the encrypted Grant, where it is
//! visible only to the recipient.
//!
//! Two KEMs are implemented:
//!
//! * `DHKEM(X25519, HKDF-SHA256)` (`0x0020`) — the protocol v10 default;
//! * `X-Wing` (`0x647a`) — the X25519 + ML-KEM-768 hybrid, available from day one
//!   for callers who accept a larger Grant envelope in exchange for resistance to
//!   harvest-now-decrypt-later.
//!
//! This satisfies `R-CRYPTO-03` in both directions: post-quantum material is
//! *implemented and selectable* through an authenticated suite identifier, and it
//! is *not mandatory*, because the IETF HPKE PQ integration is still an
//! Internet-Draft (§5.2.8). Selecting a suite is a deployment decision, and the
//! choice is carried in every object's associated data rather than inferred.

use core::fmt;

use hpke::hybrid_array::typenum::Unsigned as _;
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305 as HpkeChaChaPoly,
    kdf::HkdfSha256,
    kem::{Kem as KemTrait, X25519HkdfSha256, XWing},
};
use zeroize::Zeroizing;

use crate::codec::{self, Decode, Encode, Reader, Writer};

/// An HPKE operation failed.
///
/// As with the symmetric AEAD, the error carries no detail: a decapsulation
/// failure and an authentication failure must be indistinguishable to a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HpkeError {
    /// The named KEM is not implemented by this build.
    #[error("unsupported KEM identifier {0:#06x}")]
    UnsupportedKem(u16),
    /// A key or encapsulation had the wrong length or was not a valid element.
    #[error("malformed HPKE key material")]
    MalformedKey,
    /// Sealing or opening failed.
    #[error("HPKE operation failed")]
    Failed,
}

/// A KEM identifier from the IANA HPKE registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum KemId {
    /// `DHKEM(X25519, HKDF-SHA256)`.
    X25519HkdfSha256,
    /// `X-Wing`: X25519 + ML-KEM-768 hybrid.
    XWing,
}

impl KemId {
    /// The registry code point, as it appears in authenticated suite fields.
    pub const fn code(self) -> u16 {
        match self {
            Self::X25519HkdfSha256 => 0x0020,
            Self::XWing => 0x647a,
        }
    }

    /// Parses a registry code point.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0020 => Some(Self::X25519HkdfSha256),
            0x647a => Some(Self::XWing),
            _ => None,
        }
    }

    /// Serialized public-key length.
    pub fn public_key_len(self) -> usize {
        dispatch!(self, |K| {
            <<K as KemTrait>::PublicKey as Serializable>::OutputSize::USIZE
        })
    }

    /// Serialized encapsulated-key length.
    pub fn encapsulated_key_len(self) -> usize {
        dispatch!(self, |K| {
            <<K as KemTrait>::EncappedKey as Serializable>::OutputSize::USIZE
        })
    }

    /// Serialized private-key length.
    pub fn private_key_len(self) -> usize {
        dispatch!(self, |K| {
            <<K as KemTrait>::PrivateKey as Serializable>::OutputSize::USIZE
        })
    }

    /// Whether the KEM provides post-quantum confidentiality.
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::XWing)
    }
}

/// Expands `$body` once per implemented KEM, binding the concrete type to `$name`.
macro_rules! dispatch {
    ($id:expr, |$name:ident| $body:expr) => {{
        match $id {
            KemId::X25519HkdfSha256 => {
                type $name = X25519HkdfSha256;
                $body
            }
            KemId::XWing => {
                type $name = XWing;
                $body
            }
        }
    }};
}
use dispatch;

/// An HPKE recipient public key, tagged with its KEM.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    kem: KemId,
    bytes: Vec<u8>,
}

impl PublicKey {
    /// Parses a public key of the given KEM.
    pub fn from_bytes(kem: KemId, bytes: &[u8]) -> Result<Self, HpkeError> {
        if bytes.len() != kem.public_key_len() {
            return Err(HpkeError::MalformedKey);
        }
        // Parse-and-discard validates group membership and encoding.
        dispatch!(kem, |K| {
            <<K as KemTrait>::PublicKey as Deserializable>::from_bytes(bytes)
                .map_err(|_| HpkeError::MalformedKey)?;
        });
        Ok(Self {
            kem,
            bytes: bytes.to_vec(),
        })
    }

    /// The KEM this key belongs to.
    pub fn kem(&self) -> KemId {
        self.kem
    }

    /// The serialized key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hpke::PublicKey({:?}, {})",
            self.kem,
            codec::hex(&self.bytes)
        )
    }
}

impl Encode for PublicKey {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).uint(u64::from(self.kem.code()));
        map.key(2).bytes(&self.bytes);
        map.finish();
    }
}

impl Decode for PublicKey {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let code = map.key(1)?.u16()?;
        let kem = KemId::from_code(code)
            .ok_or(codec::CodecError::Invalid("unsupported KEM identifier"))?;
        let bytes = map.key(2)?.bytes_max(4096)?.to_vec();
        map.end()?;
        Self::from_bytes(kem, &bytes)
            .map_err(|_| codec::CodecError::Invalid("malformed HPKE public key"))
    }
}

/// An HPKE recipient private key.
#[derive(Clone)]
pub struct PrivateKey {
    kem: KemId,
    bytes: Zeroizing<Vec<u8>>,
}

impl PrivateKey {
    /// The KEM this key belongs to.
    pub fn kem(&self) -> KemId {
        self.kem
    }

    /// The serialized key. Handle with the same care as any raw secret.
    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }

    /// Reconstructs a private key from serialized bytes.
    pub fn from_bytes(kem: KemId, bytes: &[u8]) -> Result<Self, HpkeError> {
        if bytes.len() != kem.private_key_len() {
            return Err(HpkeError::MalformedKey);
        }
        dispatch!(kem, |K| {
            <<K as KemTrait>::PrivateKey as Deserializable>::from_bytes(bytes)
                .map_err(|_| HpkeError::MalformedKey)?;
        });
        Ok(Self {
            kem,
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hpke::PrivateKey({:?}, redacted)", self.kem)
    }
}

/// An HPKE-sealed message: the encapsulated key and the ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Encapsulated KEM key.
    pub enc: Vec<u8>,
    /// AEAD ciphertext.
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("hpke::Sealed")
            .field("enc_len", &self.enc.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl Encode for Sealed {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).bytes(&self.enc);
        map.key(2).bytes(&self.ciphertext);
        map.finish();
    }
}

impl Decode for Sealed {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let enc = map.key(1)?.bytes_max(4096)?.to_vec();
        let ciphertext = map.key(2)?.bytes_max(1 << 20)?.to_vec();
        map.end()?;
        Ok(Self { enc, ciphertext })
    }
}

/// Derives a deterministic HPKE keypair from input keying material.
///
/// Deterministic derivation is what allows a one-time invitation key to be
/// reconstructed from the Recovery Key after total local state loss, rather than
/// being an unrecoverable random value.
pub fn derive_keypair(kem: KemId, ikm: &[u8]) -> (PrivateKey, PublicKey) {
    let (private_bytes, public_bytes) = dispatch!(kem, |K| {
        let (sk, pk) = K::derive_keypair(ikm);
        let mut sk_bytes = sk.to_bytes();
        let out_sk = Zeroizing::new(sk_bytes.to_vec());
        zeroize::Zeroize::zeroize(sk_bytes.as_mut_slice());
        (out_sk, pk.to_bytes().to_vec())
    });
    (
        PrivateKey {
            kem,
            bytes: private_bytes,
        },
        PublicKey {
            kem,
            bytes: public_bytes,
        },
    )
}

/// Seals `plaintext` to `recipient` in HPKE base mode.
pub fn seal(
    recipient: &PublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Sealed, HpkeError> {
    dispatch!(recipient.kem, |K| {
        let pk = <<K as KemTrait>::PublicKey as Deserializable>::from_bytes(&recipient.bytes)
            .map_err(|_| HpkeError::MalformedKey)?;
        let (enc, ciphertext) = hpke::single_shot_seal::<HpkeChaChaPoly, HkdfSha256, K>(
            &OpModeS::Base,
            &pk,
            info,
            plaintext,
            aad,
        )
        .map_err(|_| HpkeError::Failed)?;
        Ok(Sealed {
            enc: enc.to_bytes().to_vec(),
            ciphertext,
        })
    })
}

/// Opens a message sealed to `recipient`.
pub fn open(
    recipient: &PrivateKey,
    sealed: &Sealed,
    info: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    if sealed.enc.len() != recipient.kem.encapsulated_key_len() {
        return Err(HpkeError::Failed);
    }
    dispatch!(recipient.kem, |K| {
        let sk = <<K as KemTrait>::PrivateKey as Deserializable>::from_bytes(&recipient.bytes)
            .map_err(|_| HpkeError::MalformedKey)?;
        let enc = <<K as KemTrait>::EncappedKey as Deserializable>::from_bytes(&sealed.enc)
            .map_err(|_| HpkeError::Failed)?;
        hpke::single_shot_open::<HpkeChaChaPoly, HkdfSha256, K>(
            &OpModeR::Base,
            &sk,
            &enc,
            info,
            &sealed.ciphertext,
            aad,
        )
        .map_err(|_| HpkeError::Failed)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEMS: [KemId; 2] = [KemId::X25519HkdfSha256, KemId::XWing];

    #[test]
    fn round_trip_for_every_kem() {
        for kem in KEMS {
            let (sk, pk) = derive_keypair(kem, b"ikm for a deterministic invitation key");
            let sealed = seal(&pk, b"info", b"aad", b"wrapped capabilities").unwrap();
            assert_eq!(sealed.enc.len(), kem.encapsulated_key_len());
            let opened = open(&sk, &sealed, b"info", b"aad").unwrap();
            assert_eq!(opened, b"wrapped capabilities");
        }
    }

    #[test]
    fn derivation_is_deterministic_and_ikm_dependent() {
        for kem in KEMS {
            let (_, a) = derive_keypair(kem, b"ikm-one");
            let (_, b) = derive_keypair(kem, b"ikm-one");
            let (_, c) = derive_keypair(kem, b"ikm-two");
            assert_eq!(a, b);
            assert_ne!(a, c);
            assert_eq!(a.as_bytes().len(), kem.public_key_len());
        }
    }

    #[test]
    fn mismatched_info_or_aad_is_rejected() {
        for kem in KEMS {
            let (sk, pk) = derive_keypair(kem, b"ikm");
            let sealed = seal(&pk, b"info", b"aad", b"payload").unwrap();
            assert_eq!(open(&sk, &sealed, b"infp", b"aad"), Err(HpkeError::Failed));
            assert_eq!(open(&sk, &sealed, b"info", b"aae"), Err(HpkeError::Failed));
        }
    }

    #[test]
    fn a_different_recipient_cannot_open() {
        for kem in KEMS {
            let (_, pk) = derive_keypair(kem, b"recipient-a");
            let (other_sk, _) = derive_keypair(kem, b"recipient-b");
            let sealed = seal(&pk, b"info", b"aad", b"payload").unwrap();
            assert!(open(&other_sk, &sealed, b"info", b"aad").is_err());
        }
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        for kem in KEMS {
            let (sk, pk) = derive_keypair(kem, b"ikm");
            let mut sealed = seal(&pk, b"info", b"aad", b"payload").unwrap();
            if let Some(byte) = sealed.ciphertext.first_mut() {
                *byte ^= 0x01;
            }
            assert_eq!(open(&sk, &sealed, b"info", b"aad"), Err(HpkeError::Failed));
        }
    }

    #[test]
    fn keys_round_trip_through_the_codec() {
        for kem in KEMS {
            let (sk, pk) = derive_keypair(kem, b"ikm");
            assert_eq!(PublicKey::from_canonical(&pk.to_canonical()).unwrap(), pk);
            let restored = PrivateKey::from_bytes(kem, sk.expose()).unwrap();
            assert_eq!(restored.expose(), sk.expose());
        }
    }

    #[test]
    fn registry_code_points_round_trip() {
        for kem in KEMS {
            assert_eq!(KemId::from_code(kem.code()), Some(kem));
        }
        assert_eq!(KemId::from_code(0x0000), None);
        assert!(!KemId::X25519HkdfSha256.is_post_quantum());
        assert!(KemId::XWing.is_post_quantum());
    }

    #[test]
    fn malformed_keys_are_rejected() {
        assert_eq!(
            PublicKey::from_bytes(KemId::X25519HkdfSha256, &[0u8; 31]),
            Err(HpkeError::MalformedKey)
        );
        assert_eq!(
            PrivateKey::from_bytes(KemId::X25519HkdfSha256, &[0u8; 33]).unwrap_err(),
            HpkeError::MalformedKey
        );
    }
}
