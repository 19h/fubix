//! Recovery-Key encoding, verification, and optional Shamir splitting (§8.1).
//!
//! # Why not BIP-39
//!
//! §5.2.7 and §6.2.16 are emphatic, and the reasoning is worth restating because
//! a mnemonic is the obvious thing to reach for. BIP-39 specifies mnemonic
//! generation *for deterministic wallets*: it mandates UTF-8 NFKD normalisation
//! of both the mnemonic and its passphrase, and it ties the seed to a specific
//! PBKDF2 parameterisation. Adopting the representation without adopting those
//! semantics produces a value that looks like a wallet seed, invites users to
//! type it into wallet software, and fails to recover for anyone whose input is
//! canonically equivalent but differently composed.
//!
//! A protocol-specific encoding avoids all of that:
//!
//! * an explicit version byte, so the format can change without ambiguity;
//! * Bech32m (BIP-350), whose BCH checksum *locates* transcription errors rather
//!   than merely detecting them, and which is case-insensitive and QR-friendly;
//! * a total length of 65 characters — comfortably inside Bech32's 90-character
//!   limit, unlike the 115-character global identifier §6.2.15 rejects;
//! * a distinctive human-readable prefix that no wallet recognises.
//!
//! # Splitting
//!
//! [`split`] and [`combine`] implement `k`-of-`n` Shamir sharing over GF(2^8) for
//! offline recovery trustees. Sharing is *not* a substitute for a backup: any `k`
//! trustees who collude reconstruct the root exactly, and fewer than `k` learn
//! nothing at all.

use core::fmt;

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{Secret, SymmetricKey, hash, random};
use crate::keys::RecoveryKey;
use crate::labels;

/// Human-readable prefix of an encoded Recovery Key.
pub const HRP: &str = "fbxrk";

/// Version byte of the current Recovery-Key encoding.
pub const ENCODING_VERSION: u8 = 1;
/// Version of the self-describing Shamir-share encoding.
pub const SHARE_ENCODING_VERSION: u8 = 3;

const SHARE_META_HRP: &str = "fbxra";
const SHARE_COMMITMENT_HRP: &str = "fbxrb";
const SHARE_VALUES_HRP: &str = "fbxrc";
const SHARE_LINE_LEN: usize = 89;

/// Length of an encoded Recovery Key, in characters.
pub const ENCODED_LEN: usize = 65;

/// A Recovery Key could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryError {
    /// The checksum did not validate; the value was mistyped or corrupted.
    #[error("recovery key checksum is invalid; check for a mistyped character")]
    Checksum,
    /// The prefix is not this protocol's.
    #[error("not a fubix recovery key")]
    WrongPrefix,
    /// The encoding version is not supported by this build.
    #[error("unsupported recovery key encoding version {0}")]
    UnsupportedVersion(u8),
    /// The payload is not the expected length.
    #[error("recovery key payload has the wrong length")]
    Length,
    /// Shamir reconstruction was given inconsistent or insufficient shares.
    #[error("recovery shares are insufficient or inconsistent")]
    Shares,
    /// The operating-system entropy source was unavailable.
    #[error(transparent)]
    Random(#[from] random::RandomError),
}

/// Renders a Recovery Key in its canonical Bech32m form.
pub fn encode(key: &RecoveryKey) -> String {
    let mut payload = Zeroizing::new([0u8; 33]);
    payload[0] = ENCODING_VERSION;
    if let Some(tail) = payload.get_mut(1..) {
        tail.copy_from_slice(key.expose());
    }
    let hrp = Hrp::parse_unchecked(HRP);
    bech32::encode::<Bech32m>(hrp, &*payload)
        .unwrap_or_else(|_| unreachable!("a 33-byte payload always fits in a Bech32m string"))
}

/// Parses a Recovery Key from its canonical form.
///
/// Whitespace and case are normalised first: users transcribe by hand, read
/// aloud, and paste from wrapped text, and none of those should be a failure.
pub fn decode(text: &str) -> Result<RecoveryKey, RecoveryError> {
    let mut normalized = Zeroizing::new(String::with_capacity(ENCODED_LEN));
    for character in text.chars() {
        if !character.is_whitespace() && character != '-' {
            if normalized.len() >= ENCODED_LEN + 32 {
                return Err(RecoveryError::Length);
            }
            normalized.push(character);
        }
    }
    let checked =
        CheckedHrpstring::new::<Bech32m>(&normalized).map_err(|_| RecoveryError::Checksum)?;
    if !checked.hrp().as_str().eq_ignore_ascii_case(HRP) {
        return Err(RecoveryError::WrongPrefix);
    }
    let payload = Zeroizing::new(checked.byte_iter().collect::<Vec<u8>>());
    let (version, key) = payload.split_first().ok_or(RecoveryError::Length)?;
    if *version != ENCODING_VERSION {
        return Err(RecoveryError::UnsupportedVersion(*version));
    }
    let secret = SymmetricKey::from_slice(key).ok_or(RecoveryError::Length)?;
    Ok(RecoveryKey::from_secret(secret))
}

/// Renders a Recovery Key in hyphenated groups, for reading aloud or copying by hand.
pub fn encode_grouped(key: &RecoveryKey) -> String {
    let encoded = encode(key);
    let (prefix, data) = encoded.split_at(HRP.len() + 1);
    let mut out = String::with_capacity(encoded.len() + 16);
    out.push_str(prefix);
    for (index, character) in data.chars().enumerate() {
        if index > 0 && index % 8 == 0 {
            out.push('-');
        }
        out.push(character);
    }
    out
}

// ---------------------------------------------------------------------------
// Shamir secret sharing over GF(2^8)
// ---------------------------------------------------------------------------

/// One share of a split Recovery Key.
#[derive(Clone, PartialEq, Eq)]
pub struct Share {
    /// Random identifier shared by every part of one split operation.
    split_id: [u8; 16],
    /// Number of parts required to reconstruct the Recovery Key.
    pub threshold: u8,
    /// Total number of parts produced by the split.
    pub total: u8,
    /// The share's non-zero x-coordinate, also its display index.
    pub index: u8,
    /// Full 256-bit keyed-domain commitment to the reconstructed Recovery Key.
    commitment: [u8; 32],
    /// The share's y-coordinates, one per byte of the secret.
    values: [u8; 32],
}

impl Share {
    /// Renders the share as three independently checksummed Bech32m lines.
    ///
    /// The 128-bit envelope checksum in the first line binds all three lines;
    /// the repeated 128-bit split identifier prevents accidental line mixing.
    /// Each line remains within Bech32's 90-character interoperability limit.
    pub fn encode(&self) -> String {
        let mut metadata = [0u8; 48];
        metadata[0] = SHARE_ENCODING_VERSION;
        metadata[1] = self.threshold;
        metadata[2] = self.total;
        metadata[3] = self.index;
        metadata[4..20].copy_from_slice(&self.split_id);
        metadata[20..36].copy_from_slice(&share_envelope_checksum(self));

        let mut commitment = [0u8; 48];
        commitment[..16].copy_from_slice(&self.split_id);
        commitment[16..].copy_from_slice(&self.commitment);

        let mut values = Zeroizing::new([0u8; 48]);
        values[..16].copy_from_slice(&self.split_id);
        values[16..].copy_from_slice(&self.values);

        [
            encode_share_line(SHARE_META_HRP, &metadata),
            encode_share_line(SHARE_COMMITMENT_HRP, &commitment),
            encode_share_line(SHARE_VALUES_HRP, &*values),
        ]
        .join("\n")
    }

    /// Parses a share from its rendering.
    pub fn decode(text: &str) -> Result<Self, RecoveryError> {
        let expected_len = SHARE_LINE_LEN.saturating_mul(3);
        let mut normalized = Zeroizing::new(String::with_capacity(expected_len));
        for character in text.chars() {
            if !character.is_whitespace() && character != '-' {
                if normalized.len() >= expected_len {
                    return Err(RecoveryError::Length);
                }
                normalized.push(character);
            }
        }
        if normalized.len() != expected_len || !normalized.is_ascii() {
            return Err(RecoveryError::Length);
        }
        let metadata = decode_share_line(
            SHARE_META_HRP,
            normalized
                .get(..SHARE_LINE_LEN)
                .ok_or(RecoveryError::Length)?,
        )?;
        let commitment_line = decode_share_line(
            SHARE_COMMITMENT_HRP,
            normalized
                .get(SHARE_LINE_LEN..SHARE_LINE_LEN * 2)
                .ok_or(RecoveryError::Length)?,
        )?;
        let values_line = decode_share_line(
            SHARE_VALUES_HRP,
            normalized
                .get(SHARE_LINE_LEN * 2..)
                .ok_or(RecoveryError::Length)?,
        )?;
        if metadata.len() != 48
            || commitment_line.len() != 48
            || values_line.len() != 48
            || metadata
                .get(36..)
                .is_none_or(|reserved| reserved != [0; 12])
        {
            return Err(RecoveryError::Length);
        }
        let version = *metadata.first().ok_or(RecoveryError::Length)?;
        if version != SHARE_ENCODING_VERSION {
            return Err(RecoveryError::UnsupportedVersion(version));
        }
        let threshold = *metadata.get(1).ok_or(RecoveryError::Length)?;
        let total = *metadata.get(2).ok_or(RecoveryError::Length)?;
        let index = *metadata.get(3).ok_or(RecoveryError::Length)?;
        if threshold < 2 || total < threshold || index == 0 || index > total {
            return Err(RecoveryError::Shares);
        }
        let split_id = <[u8; 16]>::try_from(metadata.get(4..20).ok_or(RecoveryError::Length)?)
            .map_err(|_| RecoveryError::Length)?;
        let envelope_checksum =
            <[u8; 16]>::try_from(metadata.get(20..36).ok_or(RecoveryError::Length)?)
                .map_err(|_| RecoveryError::Length)?;
        let commitment_split =
            <[u8; 16]>::try_from(commitment_line.get(..16).ok_or(RecoveryError::Length)?)
                .map_err(|_| RecoveryError::Length)?;
        let values_split =
            <[u8; 16]>::try_from(values_line.get(..16).ok_or(RecoveryError::Length)?)
                .map_err(|_| RecoveryError::Length)?;
        if split_id != commitment_split || split_id != values_split {
            return Err(RecoveryError::Shares);
        }
        let commitment =
            <[u8; 32]>::try_from(commitment_line.get(16..).ok_or(RecoveryError::Length)?)
                .map_err(|_| RecoveryError::Length)?;
        let values = <[u8; 32]>::try_from(values_line.get(16..).ok_or(RecoveryError::Length)?)
            .map_err(|_| RecoveryError::Length)?;
        let share = Self {
            split_id,
            threshold,
            total,
            index,
            commitment,
            values,
        };
        if !bool::from(share_envelope_checksum(&share).ct_eq(&envelope_checksum)) {
            return Err(RecoveryError::Checksum);
        }
        Ok(share)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.values.zeroize();
        self.commitment.zeroize();
        self.split_id.zeroize();
    }
}

fn encode_share_line(hrp: &str, payload: &[u8]) -> String {
    bech32::encode::<Bech32m>(Hrp::parse_unchecked(hrp), payload)
        .unwrap_or_else(|_| unreachable!("bounded share lines always fit Bech32m"))
}

fn decode_share_line(expected_hrp: &str, text: &str) -> Result<Vec<u8>, RecoveryError> {
    let checked = CheckedHrpstring::new::<Bech32m>(text).map_err(|_| RecoveryError::Checksum)?;
    if !checked.hrp().as_str().eq_ignore_ascii_case(expected_hrp) {
        return Err(RecoveryError::WrongPrefix);
    }
    Ok(checked.byte_iter().collect())
}

fn share_envelope_checksum(share: &Share) -> [u8; 16] {
    let digest = hash::tagged(
        labels::RECOVERY_SHARE_ENVELOPE,
        &[
            b"shamir-share-envelope-v10",
            &[
                SHARE_ENCODING_VERSION,
                share.threshold,
                share.total,
                share.index,
            ],
            &share.split_id,
            &share.commitment,
            &share.values,
        ],
    );
    let mut checksum = [0u8; 16];
    checksum.copy_from_slice(&digest.as_bytes()[..16]);
    checksum
}

impl fmt::Debug for Share {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Share {{ threshold: {}, total: {}, index: {}, values: redacted }}",
            self.threshold, self.total, self.index
        )
    }
}

/// Splits a Recovery Key into `total` shares, any `threshold` of which reconstruct it.
pub fn split(key: &RecoveryKey, threshold: u8, total: u8) -> Result<Vec<Share>, RecoveryError> {
    if threshold < 2 || total < threshold || total == u8::MAX {
        return Err(RecoveryError::Shares);
    }
    let secret = key.expose();
    let split_id = random::random_array::<16>()?;
    let commitment = share_commitment(key);
    // One independent random polynomial per secret byte, with the secret as the
    // constant term.
    let mut coefficients = Zeroizing::new(vec![[0u8; 32]; usize::from(threshold)]);
    coefficients[0] = *secret;
    for row in coefficients.iter_mut().skip(1) {
        *row = random::random_array::<32>()?;
    }

    let mut shares = Vec::with_capacity(usize::from(total));
    for index in 1..=total {
        let mut values = [0u8; 32];
        for (byte, value) in values.iter_mut().enumerate() {
            // Horner evaluation of the polynomial at x = index.
            let mut accumulator = 0u8;
            for row in coefficients.iter().rev() {
                accumulator = gf_add(gf_mul(accumulator, index), row[byte]);
            }
            *value = accumulator;
        }
        shares.push(Share {
            split_id,
            threshold,
            total,
            index,
            commitment,
            values,
        });
    }
    Ok(shares)
}

/// Reconstructs a Recovery Key from `threshold` or more distinct shares.
pub fn combine(shares: &[Share]) -> Result<RecoveryKey, RecoveryError> {
    let Some(first) = shares.first() else {
        return Err(RecoveryError::Shares);
    };
    if first.threshold < 2
        || first.total < first.threshold
        || shares.len() < usize::from(first.threshold)
        || shares.len() > usize::from(first.total)
        || shares.iter().any(|share| {
            share.split_id != first.split_id
                || share.threshold != first.threshold
                || share.total != first.total
                || share.commitment != first.commitment
                || share.index == 0
                || share.index > share.total
        })
    {
        return Err(RecoveryError::Shares);
    }
    let mut seen = shares.iter().map(|share| share.index).collect::<Vec<_>>();
    seen.sort_unstable();
    let count = seen.len();
    seen.dedup();
    if seen.len() != count || seen.first() == Some(&0) {
        return Err(RecoveryError::Shares);
    }

    let mut secret = Zeroizing::new([0u8; 32]);
    for (byte, out) in secret.iter_mut().enumerate() {
        // Lagrange interpolation at x = 0.
        let mut accumulator = 0u8;
        for (position, share) in shares.iter().enumerate() {
            let mut basis = 1u8;
            for (other_position, other) in shares.iter().enumerate() {
                if position == other_position {
                    continue;
                }
                let numerator = other.index; // x_j - 0 = x_j in GF(2^8)
                let denominator = gf_add(share.index, other.index);
                if denominator == 0 {
                    return Err(RecoveryError::Shares);
                }
                basis = gf_mul(basis, gf_div(numerator, denominator));
            }
            accumulator = gf_add(accumulator, gf_mul(share.values[byte], basis));
        }
        *out = accumulator;
    }
    let recovered = RecoveryKey::from_secret(Secret::new(*secret));
    if !bool::from(share_commitment(&recovered).ct_eq(&first.commitment)) {
        return Err(RecoveryError::Shares);
    }
    Ok(recovered)
}

fn share_commitment(key: &RecoveryKey) -> [u8; 32] {
    hash::tagged(labels::RECOVERY_SHARE_COMMITMENT, &[key.expose()]).to_bytes()
}

/// Addition in GF(2^8) is exclusive-or.
const fn gf_add(left: u8, right: u8) -> u8 {
    left ^ right
}

/// Multiplication in GF(2^8) modulo the AES polynomial `x^8 + x^4 + x^3 + x + 1`.
///
/// Written branch-free over a fixed eight iterations so that the running time
/// does not depend on the operands.
const fn gf_mul(left: u8, right: u8) -> u8 {
    let mut a = left;
    let mut b = right;
    let mut product = 0u8;
    let mut step = 0;
    while step < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        product ^= a & mask;
        let high = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & high);
        b >>= 1;
        step += 1;
    }
    product
}

/// Multiplicative inverse in GF(2^8), by exponentiation to the power 254.
const fn gf_inv(value: u8) -> u8 {
    let mut result = 1u8;
    let mut base = value;
    // 254 = 0b1111_1110.
    let mut exponent = 254u32;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}

const fn gf_div(numerator: u8, denominator: u8) -> u8 {
    gf_mul(numerator, gf_inv(denominator))
}

/// A short local fingerprint of a Recovery Key, for confirming a transcription.
///
/// This value never leaves the device: §8 rule 4 forbids sending anything
/// globally derived from the root to the server, and this is exactly such a
/// value. It exists so a user can compare what they wrote down against what the
/// client holds.
pub fn fingerprint(key: &RecoveryKey) -> String {
    let digest = hash::tagged(labels::RECOVERY_ENCODING, &[key.expose()]);
    let bytes = digest.as_bytes();
    let short = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    format!("{short:08X}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> RecoveryKey {
        RecoveryKey::from_secret(SymmetricKey::new([byte; 32]))
    }

    #[test]
    fn encoding_round_trips_and_has_the_documented_shape() {
        let original = RecoveryKey::generate().unwrap();
        let text = encode(&original);
        assert!(text.starts_with(&format!("{HRP}1")));
        assert_eq!(text.len(), ENCODED_LEN);
        assert!(text.len() <= 90, "Bech32 total length limit");
        assert_eq!(decode(&text).unwrap().expose(), original.expose());
    }

    #[test]
    fn decoding_tolerates_case_whitespace_and_grouping() {
        let original = key(0x5A);
        let text = encode(&original);
        for variant in [
            text.to_uppercase(),
            format!(" {text}\n"),
            encode_grouped(&original),
            text.chars()
                .collect::<Vec<_>>()
                .chunks(4)
                .map(|c| c.iter().collect::<String>())
                .collect::<Vec<_>>()
                .join(" "),
        ] {
            assert_eq!(
                decode(&variant).unwrap().expose(),
                original.expose(),
                "{variant}"
            );
        }
    }

    /// The checksum must catch every single-character transcription error.
    #[test]
    fn every_single_character_substitution_is_detected() {
        let text = encode(&key(3));
        let alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let data_start = HRP.len() + 1;
        for position in data_start..text.len() {
            for replacement in alphabet.chars() {
                let mut candidate: Vec<char> = text.chars().collect();
                if candidate[position] == replacement {
                    continue;
                }
                candidate[position] = replacement;
                let candidate: String = candidate.into_iter().collect();
                assert!(
                    decode(&candidate).is_err(),
                    "undetected substitution: {candidate}"
                );
            }
        }
    }

    #[test]
    fn a_foreign_prefix_is_rejected() {
        let hrp = Hrp::parse_unchecked("bc");
        let text = bech32::encode::<Bech32m>(hrp, &[ENCODING_VERSION; 33]).unwrap();
        assert_eq!(decode(&text), Err(RecoveryError::WrongPrefix));
    }

    #[test]
    fn an_unknown_version_is_rejected_rather_than_guessed() {
        let hrp = Hrp::parse_unchecked(HRP);
        let mut payload = [0u8; 33];
        payload[0] = 9;
        let text = bech32::encode::<Bech32m>(hrp, &payload).unwrap();
        assert_eq!(decode(&text), Err(RecoveryError::UnsupportedVersion(9)));
    }

    #[test]
    fn a_plain_bech32_checksum_is_not_accepted_for_bech32m() {
        let hrp = Hrp::parse_unchecked(HRP);
        let mut payload = [0u8; 33];
        payload[0] = ENCODING_VERSION;
        let text = bech32::encode::<bech32::Bech32>(hrp, &payload).unwrap();
        assert_eq!(decode(&text), Err(RecoveryError::Checksum));
    }

    #[test]
    fn galois_field_arithmetic_is_consistent() {
        assert_eq!(gf_mul(0, 5), 0);
        assert_eq!(gf_mul(1, 5), 5);
        assert_eq!(gf_mul(0x57, 0x83), 0xC1); // FIPS 197 worked example.
        for value in 1..=255u8 {
            assert_eq!(
                gf_mul(value, gf_inv(value)),
                1,
                "inverse failed for {value}"
            );
            assert_eq!(gf_div(value, value), 1);
        }
    }

    #[test]
    fn any_threshold_subset_reconstructs_the_secret() {
        let original = RecoveryKey::generate().unwrap();
        let shares = split(&original, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        // Every 3-subset of the 5 shares must reconstruct.
        for a in 0..5 {
            for b in (a + 1)..5 {
                for c in (b + 1)..5 {
                    let subset = [shares[a].clone(), shares[b].clone(), shares[c].clone()];
                    assert_eq!(combine(&subset).unwrap().expose(), original.expose());
                }
            }
        }
        // And all five together must also reconstruct.
        assert_eq!(combine(&shares).unwrap().expose(), original.expose());
    }

    #[test]
    fn fewer_than_threshold_shares_are_rejected() {
        let original = RecoveryKey::generate().unwrap();
        let shares = split(&original, 3, 5).unwrap();
        let insufficient = [shares[0].clone(), shares[1].clone()];
        assert_eq!(combine(&insufficient).unwrap_err(), RecoveryError::Shares);
    }

    #[test]
    fn duplicate_or_zero_index_shares_are_rejected() {
        let shares = split(&key(1), 2, 3).unwrap();
        let duplicate = [shares[0].clone(), shares[0].clone()];
        assert_eq!(combine(&duplicate).unwrap_err(), RecoveryError::Shares);
        assert_eq!(combine(&shares[..1]).unwrap_err(), RecoveryError::Shares);
    }

    #[test]
    fn share_parameters_are_validated() {
        assert!(
            split(&key(1), 1, 3).is_err(),
            "a threshold of one is not sharing"
        );
        assert!(
            split(&key(1), 4, 3).is_err(),
            "threshold above total is unsatisfiable"
        );
        assert!(
            split(&key(1), 2, 255).is_err(),
            "x = 0 is reserved for the secret"
        );
    }

    #[test]
    fn shares_round_trip_through_their_encoding() {
        let shares = split(&key(9), 2, 3).unwrap();
        for share in &shares {
            let text = share.encode();
            let lines: Vec<_> = text.lines().collect();
            assert_eq!(lines.len(), 3);
            assert!(lines[0].starts_with("fbxra1"));
            assert!(lines[1].starts_with("fbxrb1"));
            assert!(lines[2].starts_with("fbxrc1"));
            assert!(lines.iter().all(|line| line.len() <= 90));
            assert_eq!(&Share::decode(&text).unwrap(), share);
        }
        assert!(Share::decode("fbxra1qqqq").is_err());
    }

    #[test]
    fn share_lines_cannot_be_substituted_or_mixed() {
        let first = split(&key(7), 2, 3).unwrap()[0].encode();
        let second = split(&key(8), 2, 3).unwrap()[0].encode();
        let mut changed = first.as_bytes().to_vec();
        let position = changed.iter().position(|byte| *byte == b'q').unwrap_or(10);
        changed[position] = if changed[position] == b'q' {
            b'p'
        } else {
            b'q'
        };
        assert!(Share::decode(core::str::from_utf8(&changed).unwrap()).is_err());

        let mut mixed: Vec<_> = first.lines().collect();
        mixed[2] = second.lines().nth(2).unwrap();
        assert!(Share::decode(&mixed.join("\n")).is_err());
    }

    #[test]
    fn shares_from_different_splits_are_rejected() {
        let first = split(&key(9), 2, 3).unwrap();
        let second = split(&key(9), 2, 3).unwrap();
        assert_eq!(
            combine(&[first[0].clone(), second[1].clone()]).unwrap_err(),
            RecoveryError::Shares
        );
    }

    #[test]
    fn fingerprints_are_stable_and_key_dependent() {
        assert_eq!(fingerprint(&key(1)), fingerprint(&key(1)));
        assert_ne!(fingerprint(&key(1)), fingerprint(&key(2)));
        assert_eq!(fingerprint(&key(1)).len(), 8);
    }
}
