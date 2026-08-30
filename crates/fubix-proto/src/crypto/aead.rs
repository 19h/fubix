//! Versioned, randomized, key-committing authenticated encryption.
//!
//! # Construction
//!
//! ```text
//! okm            = HKDF-Expand-SHA256(key, "fubix/aead-v6" || aad, 64)
//! k_enc, k_com   = okm[0..32], okm[32..64]
//! nonce          = random(24)
//! sealed         = version(3) || k_com || nonce
//!                  || XChaCha20-Poly1305(k_enc, nonce, aad, plaintext)
//! ```
//!
//! A fresh nonce is mandatory for every seal invocation, including mutable-cell
//! races, journal rewrites, exports, and retries reconstructed after a crash.
//! Callers that need byte-identical retries must persist and resend the returned
//! envelope; they must not call [`seal`] a second time.
//!
//! **The ciphertext commits to the key.** `k_com` is published alongside the
//! ciphertext, so a ciphertext cannot be constructed that opens successfully
//! under two different keys. ChaCha20-Poly1305 alone is not key-committing;
//! publishing a KDF-derived commitment is the standard `UtC`-style fix and closes
//! partitioning-oracle attacks against multi-recipient Grants and against a
//! server that attempts to substitute one object's ciphertext for another's.
//!
//! The leading envelope byte makes the framing independently versioned from the
//! object schema. Unknown and legacy envelope versions are rejected before key
//! commitment or AEAD verification.

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{AeadInOut, Buffer},
};
use subtle::ConstantTimeEq;

use super::kdf;
use super::random::{self, RandomError};
use super::secret::{Secret, SymmetricKey};

/// Ciphertext-envelope version emitted by this implementation.
pub const ENVELOPE_VERSION: u8 = 3;
/// Length of the serialized envelope-version field.
pub const VERSION_LEN: usize = 1;

/// Length of the published key commitment.
pub const COMMITMENT_LEN: usize = 32;
/// Length of the XChaCha20-Poly1305 nonce.
pub const NONCE_LEN: usize = 24;
/// Length of the Poly1305 authentication tag.
pub const TAG_LEN: usize = 16;
/// Total ciphertext expansion over the plaintext length.
pub const OVERHEAD: usize = VERSION_LEN + COMMITMENT_LEN + NONCE_LEN + TAG_LEN;

const DERIVATION_LABEL: &[u8] = b"fubix/aead-v6";

/// Authenticated decryption failed.
///
/// The variant is deliberately opaque: distinguishing "wrong key" from "tampered
/// ciphertext" would be an oracle, and every caller treats both identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("authenticated decryption failed")]
pub struct AeadError;

fn subkeys(key: &SymmetricKey, aad: &[u8]) -> (SymmetricKey, [u8; COMMITMENT_LEN]) {
    let okm = kdf::derive::<64>(key, &[DERIVATION_LABEL, aad]);
    let bytes = okm.expose();
    let mut enc = [0u8; 32];
    let mut com = [0u8; COMMITMENT_LEN];
    // Fixed-size copies from a fixed-size array; no fallible indexing.
    let (enc_half, com_half) = bytes.split_at(32);
    enc.copy_from_slice(enc_half);
    com.copy_from_slice(com_half);
    (Secret::new(enc), com)
}

/// Encrypts `plaintext` under `key`, binding `aad`.
///
/// Returns `version || commitment || nonce || ciphertext || tag`.
///
/// Randomness failure is returned to the caller. There is intentionally no
/// deterministic fallback because doing so would recreate the v2 nonce-reuse
/// vulnerability.
pub fn seal(key: &SymmetricKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, RandomError> {
    let (enc, commitment) = subkeys(key, aad);
    let cipher = XChaCha20Poly1305::new(enc.expose().into());
    let nonce = random::random_array::<NONCE_LEN>()?;

    let mut prefix = Vec::with_capacity(VERSION_LEN + COMMITMENT_LEN + NONCE_LEN);
    prefix.push(ENVELOPE_VERSION);
    prefix.extend_from_slice(&commitment);
    prefix.extend_from_slice(&nonce);
    let mut buffer = SealedBuffer::with_prefix(&prefix, plaintext);
    cipher
        .encrypt_in_place(&nonce.into(), aad, &mut buffer)
        .unwrap_or_else(|_| unreachable!("in-place encryption into a growable buffer cannot fail"));
    Ok(buffer.into_vec())
}

/// Decrypts a value produced by [`seal`].
pub fn open(key: &SymmetricKey, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, AeadError> {
    let (&version, rest) = sealed.split_first().ok_or(AeadError)?;
    if version != ENVELOPE_VERSION {
        return Err(AeadError);
    }
    let (commitment, rest) = rest.split_at_checked(COMMITMENT_LEN).ok_or(AeadError)?;
    let (nonce_bytes, body) = rest.split_at_checked(NONCE_LEN).ok_or(AeadError)?;
    let nonce: &[u8; NONCE_LEN] = nonce_bytes.try_into().map_err(|_| AeadError)?;
    if body.len() < TAG_LEN {
        return Err(AeadError);
    }
    let (enc, expected) = subkeys(key, aad);
    // Checked before decryption so that a key mismatch never reaches the AEAD.
    if !bool::from(commitment.ct_eq(&expected)) {
        return Err(AeadError);
    }
    let mut buffer = body.to_vec();
    XChaCha20Poly1305::new(enc.expose().into())
        .decrypt_in_place(nonce.into(), aad, &mut buffer)
        .map_err(|_| AeadError)?;
    Ok(buffer)
}

/// Ciphertext length for a given plaintext length.
pub const fn sealed_len(plaintext_len: usize) -> usize {
    plaintext_len.saturating_add(OVERHEAD)
}

/// Plaintext length for a given ciphertext length, if the ciphertext is well formed.
pub const fn plaintext_len(sealed_len: usize) -> Option<usize> {
    sealed_len.checked_sub(OVERHEAD)
}

/// Whether bytes have the minimum framing and current envelope version.
///
/// This is only a structural check for services that cannot authenticate an
/// encrypted value. It is not a substitute for [`open`].
pub fn is_well_formed(sealed: &[u8]) -> bool {
    sealed.len() >= OVERHEAD && sealed.first() == Some(&ENVELOPE_VERSION)
}

/// A buffer that keeps a fixed prefix outside the region the AEAD operates on.
///
/// This lets the commitment and the ciphertext live in one allocation without
/// copying the ciphertext afterwards.
struct SealedBuffer {
    data: Vec<u8>,
    prefix: usize,
}

impl SealedBuffer {
    fn with_prefix(prefix: &[u8], body: &[u8]) -> Self {
        let mut data = Vec::with_capacity(
            prefix
                .len()
                .saturating_add(body.len())
                .saturating_add(TAG_LEN),
        );
        data.extend_from_slice(prefix);
        data.extend_from_slice(body);
        Self {
            data,
            prefix: prefix.len(),
        }
    }

    fn into_vec(self) -> Vec<u8> {
        self.data
    }
}

impl AsRef<[u8]> for SealedBuffer {
    fn as_ref(&self) -> &[u8] {
        self.data.get(self.prefix..).unwrap_or_default()
    }
}

impl AsMut<[u8]> for SealedBuffer {
    fn as_mut(&mut self) -> &mut [u8] {
        let prefix = self.prefix;
        self.data.get_mut(prefix..).unwrap_or_default()
    }
}

impl Buffer for SealedBuffer {
    fn extend_from_slice(&mut self, other: &[u8]) -> chacha20poly1305::aead::Result<()> {
        self.data.extend_from_slice(other);
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.data.truncate(self.prefix.saturating_add(len));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> SymmetricKey {
        SymmetricKey::new([byte; 32])
    }

    #[test]
    fn round_trip() {
        let sealed = seal(&key(1), b"header", b"payload").unwrap();
        assert_eq!(sealed.len(), sealed_len(b"payload".len()));
        assert_eq!(open(&key(1), b"header", &sealed).unwrap(), b"payload");
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let sealed = seal(&key(1), b"h", b"").unwrap();
        assert_eq!(open(&key(1), b"h", &sealed).unwrap(), b"");
    }

    #[test]
    fn wrong_key_is_rejected() {
        let sealed = seal(&key(1), b"header", b"payload").unwrap();
        assert_eq!(open(&key(2), b"header", &sealed), Err(AeadError));
    }

    #[test]
    fn modified_associated_data_is_rejected() {
        let sealed = seal(&key(1), b"header", b"payload").unwrap();
        assert_eq!(open(&key(1), b"heades", &sealed), Err(AeadError));
    }

    #[test]
    fn every_single_bit_flip_is_detected() {
        let sealed = seal(&key(1), b"header", b"payload-of-some-length").unwrap();
        for index in 0..sealed.len() {
            for bit in 0..8u32 {
                let mut tampered = sealed.clone();
                if let Some(byte) = tampered.get_mut(index) {
                    *byte ^= 1u8 << bit;
                }
                assert_eq!(open(&key(1), b"header", &tampered), Err(AeadError));
            }
        }
    }

    #[test]
    fn truncated_ciphertext_is_rejected() {
        let sealed = seal(&key(1), b"h", b"payload").unwrap();
        for length in 0..sealed.len() {
            assert_eq!(
                open(&key(1), b"h", sealed.get(..length).unwrap()),
                Err(AeadError)
            );
        }
    }

    #[test]
    fn every_seal_uses_a_fresh_nonce() {
        let first = seal(&key(3), b"aad", b"pt").unwrap();
        let second = seal(&key(3), b"aad", b"pt").unwrap();
        assert_ne!(first, second);
        let nonce_start = VERSION_LEN + COMMITMENT_LEN;
        assert_ne!(
            first.get(nonce_start..nonce_start + NONCE_LEN),
            second.get(nonce_start..nonce_start + NONCE_LEN)
        );
        assert_eq!(open(&key(3), b"aad", &first).unwrap(), b"pt");
        assert_eq!(open(&key(3), b"aad", &second).unwrap(), b"pt");
    }

    #[test]
    fn repeated_mutable_state_seals_never_reuse_a_nonce() {
        let nonce_start = VERSION_LEN + COMMITMENT_LEN;
        let mut seen = std::collections::BTreeSet::new();
        for generation in 0..4096u64 {
            // Deliberately hold key and AAD constant: this is the adversarial
            // condition that broke protocol v2 journal and retry encryption.
            let sealed = seal(&key(9), b"same mutable context", &generation.to_be_bytes()).unwrap();
            let nonce: [u8; NONCE_LEN] = sealed
                .get(nonce_start..nonce_start + NONCE_LEN)
                .unwrap()
                .try_into()
                .unwrap();
            assert!(
                seen.insert(nonce),
                "nonce repeated at generation {generation}"
            );
        }
    }

    #[test]
    fn commitment_binds_the_key() {
        // Two different keys must never produce the same commitment prefix, so a
        // ciphertext cannot be made to open under both.
        let a = seal(&key(1), b"aad", b"pt").unwrap();
        let b = seal(&key(2), b"aad", b"pt").unwrap();
        let start = VERSION_LEN;
        assert_ne!(
            a.get(start..start + COMMITMENT_LEN),
            b.get(start..start + COMMITMENT_LEN)
        );
    }

    #[test]
    fn length_accounting_is_exact() {
        for length in [0usize, 1, 15, 16, 17, 1024] {
            let sealed = seal(&key(7), b"a", &vec![0xAB; length]).unwrap();
            assert_eq!(sealed.len(), sealed_len(length));
            assert_eq!(plaintext_len(sealed.len()), Some(length));
        }
        assert_eq!(plaintext_len(0), None);
    }

    #[test]
    fn legacy_and_unknown_envelope_versions_are_rejected() {
        let mut sealed = seal(&key(1), b"aad", b"payload").unwrap();
        sealed[0] = 2;
        assert_eq!(open(&key(1), b"aad", &sealed), Err(AeadError));
    }

    #[test]
    fn structural_validation_rejects_short_and_legacy_envelopes() {
        let sealed = seal(&key(1), b"aad", b"payload").unwrap();
        assert!(is_well_formed(&sealed));
        assert!(!is_well_formed(&sealed[..OVERHEAD - 1]));
        let mut legacy = sealed;
        legacy[0] = ENVELOPE_VERSION - 1;
        assert!(!is_well_formed(&legacy));
    }
}
