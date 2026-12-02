//! HKDF-SHA-256 key derivation and HMAC-SHA-256, as specified in §8 and §11.2.

use hkdf::Hkdf;
use hmac::{KeyInit as _, Mac as _, SimpleHmac};
use sha2::Sha256;

use super::secret::{Secret, SymmetricKey};

/// A pseudorandom key produced by `HKDF-Extract`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prk(SymmetricKey);

impl Prk {
    /// Wraps existing PRK material.
    pub fn new(key: SymmetricKey) -> Self {
        Self(key)
    }

    /// Borrows the PRK bytes.
    pub fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }
}

/// `HKDF-Extract(salt, ikm)` with SHA-256.
pub fn extract(salt: &[u8], ikm: &[u8]) -> Prk {
    let (mut prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&prk);
    zeroize::Zeroize::zeroize(&mut prk);
    Prk(Secret::new(*bytes))
}

/// `HKDF-Expand(prk, info, N)` with SHA-256.
///
/// `info` is supplied as a sequence of parts that are concatenated without
/// framing, matching the way the specification writes labels such as
/// `"catalog-slot-key-v10" || u64be(e) || u16be(i)`.
pub fn expand<const N: usize>(prk: &Prk, info: &[&[u8]]) -> Secret<N> {
    const MAX_OKM: usize = 255 * 32;
    const {
        assert!(N <= MAX_OKM, "HKDF output length exceeds 255 * HashLen");
    }
    let hkdf = Hkdf::<Sha256>::from_prk(prk.expose())
        .unwrap_or_else(|_| unreachable!("a 32-byte PRK always satisfies the HashLen minimum"));
    let mut okm = zeroize::Zeroizing::new([0u8; N]);
    hkdf.expand_multi_info(info, &mut *okm)
        .unwrap_or_else(|_| unreachable!("output length is checked against 255 * HashLen above"));
    Secret::new(*okm)
}

/// Derives a subkey directly from an existing uniformly random key.
///
/// When the input is already a uniformly distributed 256-bit key, the extract
/// step is unnecessary; RFC 5869 §3.3 permits skipping it. Every protocol
/// derivation from an existing key therefore uses this function, and only the
/// Recovery Key — the single value that enters the hierarchy from outside — goes
/// through [`extract`].
pub fn derive<const N: usize>(key: &SymmetricKey, info: &[&[u8]]) -> Secret<N> {
    expand(&Prk(key.clone()), info)
}

/// `HMAC-SHA-256(key, parts)`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = SimpleHmac::<Sha256>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("SimpleHmac accepts keys of any length"));
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::hex;

    #[test]
    fn rfc_5869_test_case_1() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let prk = extract(&salt, &ikm);
        assert_eq!(
            hex(prk.expose()),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = expand::<42>(&prk, &[&info]);
        assert_eq!(
            hex(okm.expose_slice()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn rfc_4231_hmac_test_case_2() {
        assert_eq!(
            hex(&hmac_sha256(
                b"Jefe",
                &[b"what do ya want ", b"for nothing?"]
            )),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn info_parts_are_concatenated_without_framing() {
        let prk = extract(b"s", b"i");
        assert_eq!(
            expand::<32>(&prk, &[b"abc"]),
            expand::<32>(&prk, &[b"a", b"bc"])
        );
    }

    #[test]
    fn distinct_labels_produce_distinct_keys() {
        let key = SymmetricKey::new([9u8; 32]);
        assert_ne!(
            derive::<32>(&key, &[b"label-a"]),
            derive::<32>(&key, &[b"label-b"])
        );
    }
}
