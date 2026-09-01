//! Domain-separated hashing.
//!
//! Two hash functions are used, each where the architecture specifies it:
//!
//! * **BLAKE3** for object hashes, revision-DAG parent references, body hashes,
//!   Merkle witness nodes, and request body digests — everything performance
//!   sensitive and internal to this protocol;
//! * **SHA-256** where §8, §11.2 and §12 name it explicitly (HKDF, HMAC slot
//!   locators, and the Sigil seed), so that an independent implementation can
//!   reproduce those values from the specification text alone.
//!
//! All BLAKE3 hashing goes through [`tagged`], which frames the domain label and
//! every input with an explicit length prefix. Unframed concatenation is a
//! collision source: `H("ab" || "c")` and `H("a" || "bc")` must not coincide.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};

use crate::codec::{self, Decode, Encode, Reader, Writer};

/// Length of every digest in protocol v10.
pub const DIGEST_LEN: usize = 32;

/// A 256-bit BLAKE3 digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Digest([u8; DIGEST_LEN]);

impl Digest {
    /// Wraps raw digest bytes.
    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw digest bytes.
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }

    /// Returns the raw digest bytes by value.
    pub const fn to_bytes(self) -> [u8; DIGEST_LEN] {
        self.0
    }

    /// Attempts to wrap a slice of exactly [`DIGEST_LEN`] bytes.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; DIGEST_LEN]>::try_from(bytes).ok().map(Self)
    }

    /// Lowercase hexadecimal rendering.
    pub fn to_hex(self) -> String {
        codec::hex(&self.0)
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl ConstantTimeEq for Digest {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl Encode for Digest {
    fn encode(&self, writer: &mut Writer) {
        writer.bytes(&self.0);
    }
}

impl Decode for Digest {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        reader.byte_array::<DIGEST_LEN>().map(Self)
    }
}

/// An incremental, domain-separated BLAKE3 hasher.
///
/// Each `update` call contributes a length-prefixed frame, so the sequence of
/// inputs is unambiguously recoverable from the hashed byte stream.
#[derive(Clone)]
pub struct Hasher(blake3::Hasher);

impl Hasher {
    /// Starts a hash under the given domain label.
    pub fn new(domain: &[u8]) -> Self {
        let mut inner = blake3::Hasher::new();
        frame(&mut inner, domain);
        Self(inner)
    }

    /// Absorbs one length-prefixed input frame.
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        frame(&mut self.0, data);
        self
    }

    /// Absorbs a `u64` as an eight-byte big-endian frame.
    pub fn update_u64(&mut self, value: u64) -> &mut Self {
        self.update(&value.to_be_bytes())
    }

    /// Finalizes the hash.
    pub fn finalize(&self) -> Digest {
        Digest(*self.0.finalize().as_bytes())
    }
}

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hasher(..)")
    }
}

fn frame(hasher: &mut blake3::Hasher, data: &[u8]) {
    hasher.update(&(data.len() as u64).to_be_bytes());
    hasher.update(data);
}

/// Hashes `parts` under `domain` with unambiguous length framing.
pub fn tagged(domain: &[u8], parts: &[&[u8]]) -> Digest {
    let mut hasher = Hasher::new(domain);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

/// Computes SHA-256, used only where the specification names it explicitly.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_prevents_concatenation_collisions() {
        assert_ne!(tagged(b"d", &[b"ab", b"c"]), tagged(b"d", &[b"a", b"bc"]));
        assert_ne!(tagged(b"d", &[b"abc"]), tagged(b"d", &[b"ab", b"c"]));
    }

    #[test]
    fn domain_separation_changes_the_digest() {
        assert_ne!(tagged(b"one", &[b"x"]), tagged(b"two", &[b"x"]));
    }

    #[test]
    fn digest_round_trips_through_the_codec() {
        let digest = tagged(b"d", &[b"payload"]);
        let encoded = digest.to_canonical();
        assert_eq!(Digest::from_canonical(&encoded).unwrap(), digest);
    }

    #[test]
    fn sha256_matches_the_published_test_vector() {
        // NIST FIPS 180-4, one-block message "abc".
        assert_eq!(
            codec::hex(&sha256(&[b"abc"])),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
