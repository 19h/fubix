//! Length-class padding for stored objects and network frames (§20).
//!
//! Ciphertext length is plaintext metadata. Two profiles are provided, and the
//! active one is a deployment choice that the interface must state (§20.3):
//!
//! * [`Profile::PowerOfTwo`] — the low-complexity default. Simple, obviously
//!   correct, bounded below roughly twice the unpadded size.
//! * [`Profile::Padme`] — the PURB construction (Nikitin et al., PoPETs 2019),
//!   which reports at most 12% overhead by allowing more, finer classes at large
//!   sizes while still collapsing many lengths onto each class.
//!
//! Three rules from §20.3 are enforced by this module rather than left to callers:
//!
//! 1. **Padding is applied after serialization and compression, before the AEAD**,
//!    so the padding is inside the authenticated ciphertext and a network
//!    observer sees only the class.
//! 2. **Padding bytes are zero and are verified on removal.** Non-zero padding
//!    would be a covert channel available to any party that can write an object.
//! 3. **A floor may be carried forward.** §6.2.7 records a real failure: hiding
//!    or shortening content shrank the ciphertext class and thereby announced
//!    that a substantial deletion had occurred. [`pad_with_floor`] keeps a
//!    transition at or above the previous class.

use crate::codec::{self, Decode, Encode, Reader, Writer};

/// Bytes prepended to record the true payload length.
const LENGTH_PREFIX: usize = 4;

/// Smallest class any padded object occupies.
pub const MIN_CLASS: usize = 4096;

/// Largest payload the protocol will pad, before overhead.
///
/// §21 requires a fixed maximum object size; four mebibytes is the top
/// power-of-two class and matches the class table in §20.1.
pub const MAX_PAYLOAD: usize = (4 << 20) - LENGTH_PREFIX;

/// The power-of-two class table from §20.1.
pub const POWER_OF_TWO_CLASSES: &[usize] =
    &[4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20];

/// A padding profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum Profile {
    /// Coarse power-of-two classes.
    #[default]
    PowerOfTwo = 1,
    /// The Padmé construction: finer classes, lower worst-case overhead.
    Padme = 2,
}

impl Profile {
    /// The wire code point.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Parses a wire code point.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::PowerOfTwo),
            2 => Some(Self::Padme),
            _ => None,
        }
    }

    /// The padded length for a framed payload of `len` bytes.
    pub const fn class_for(self, len: usize) -> usize {
        match self {
            Self::PowerOfTwo => power_of_two_class(len),
            Self::Padme => padme_class(len),
        }
    }

    /// A short human-facing name for the security-state panel.
    pub const fn name(self) -> &'static str {
        match self {
            Self::PowerOfTwo => "power-of-two",
            Self::Padme => "padme",
        }
    }
}

impl Encode for Profile {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(u64::from(self.code()));
    }
}

impl Decode for Profile {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let code = reader.u16()?;
        Self::from_code(code).ok_or(codec::CodecError::Invalid("unknown padding profile"))
    }
}

/// Padding or unpadding failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PaddingError {
    /// The payload exceeds the protocol's fixed maximum object size.
    #[error("payload of {len} bytes exceeds the {MAX_PAYLOAD}-byte maximum")]
    TooLarge {
        /// The offending payload length.
        len: usize,
    },
    /// The padded buffer is shorter than its own framing.
    #[error("padded buffer is malformed")]
    Malformed,
    /// The declared payload length does not fit inside the padded buffer.
    #[error("declared payload length is inconsistent with the padded buffer")]
    Inconsistent,
    /// A padding byte was not zero.
    #[error("padding contains non-zero bytes")]
    NonZeroPadding,
}

/// The next power-of-two class at or above `len`, floored at [`MIN_CLASS`].
const fn power_of_two_class(len: usize) -> usize {
    if len <= MIN_CLASS {
        return MIN_CLASS;
    }
    // `next_power_of_two` on a value above MIN_CLASS cannot be zero, and the
    // caller has already rejected payloads above MAX_PAYLOAD.
    len.next_power_of_two()
}

/// The Padmé class at or above `len`, floored at [`MIN_CLASS`].
///
/// ```text
/// E        = floor(log2(L))
/// S        = floor(log2(E)) + 1
/// lastBits = E - S
/// mask     = 2^lastBits - 1
/// padded   = (L + mask) & ~mask
/// ```
const fn padme_class(len: usize) -> usize {
    if len <= MIN_CLASS {
        return MIN_CLASS;
    }
    let bits = usize::BITS - len.leading_zeros(); // = floor(log2(L)) + 1
    let e = bits - 1;
    // `e >= 12` here because `len > MIN_CLASS == 2^12`, so `log2(e)` is defined.
    let s = (usize::BITS - (e as usize).leading_zeros()) as usize; // floor(log2(E)) + 1
    let last_bits = (e as usize) - s;
    let mask = (1usize << last_bits) - 1;
    (len + mask) & !mask
}

/// Frames and pads `payload` to the next class of `profile`.
pub fn pad(profile: Profile, payload: &[u8]) -> Result<Vec<u8>, PaddingError> {
    pad_with_floor(profile, payload, 0)
}

/// Frames and pads `payload` to at least `floor` bytes.
///
/// `floor` implements the non-shrinking rule of §6.2.7: pass the previous
/// object's padded length when a visibility change or shortened edit must not
/// disclose that content was removed.
pub fn pad_with_floor(
    profile: Profile,
    payload: &[u8],
    floor: usize,
) -> Result<Vec<u8>, PaddingError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(PaddingError::TooLarge { len: payload.len() });
    }
    let max_class = MAX_PAYLOAD.saturating_add(LENGTH_PREFIX);
    if floor > max_class {
        return Err(PaddingError::TooLarge { len: floor });
    }
    let framed = payload.len().saturating_add(LENGTH_PREFIX);
    let target = profile
        .class_for(framed)
        .max(profile.class_for(floor.max(framed)));

    let mut out = vec![0u8; target];
    // `payload.len() <= MAX_PAYLOAD` was established above, and MAX_PAYLOAD is
    // well inside `u32`, so this conversion cannot fail.
    let length =
        u32::try_from(payload.len()).map_err(|_| PaddingError::TooLarge { len: payload.len() })?;
    let length_bytes = length.to_be_bytes();
    if let Some(prefix) = out.get_mut(..LENGTH_PREFIX) {
        prefix.copy_from_slice(&length_bytes);
    }
    if let Some(body) = out.get_mut(LENGTH_PREFIX..framed) {
        body.copy_from_slice(payload);
    }
    Ok(out)
}

/// Removes framing and padding, verifying that every padding byte is zero.
pub fn unpad(padded: &[u8]) -> Result<&[u8], PaddingError> {
    let prefix = padded.get(..LENGTH_PREFIX).ok_or(PaddingError::Malformed)?;
    let mut length_bytes = [0u8; LENGTH_PREFIX];
    length_bytes.copy_from_slice(prefix);
    let len = u32::from_be_bytes(length_bytes) as usize;

    let end = len
        .checked_add(LENGTH_PREFIX)
        .ok_or(PaddingError::Inconsistent)?;
    let payload = padded
        .get(LENGTH_PREFIX..end)
        .ok_or(PaddingError::Inconsistent)?;
    let tail = padded.get(end..).ok_or(PaddingError::Inconsistent)?;
    if tail.iter().fold(0u8, |acc, byte| acc | *byte) != 0 {
        return Err(PaddingError::NonZeroPadding);
    }
    Ok(payload)
}

/// Overhead ratio of a class relative to a framed payload, for diagnostics.
pub fn overhead_ratio(profile: Profile, payload_len: usize) -> f64 {
    let framed = payload_len.saturating_add(LENGTH_PREFIX);
    let class = profile.class_for(framed);
    #[allow(clippy::cast_precision_loss)]
    {
        (class as f64) / (framed.max(1) as f64) - 1.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_of_two_classes_match_the_specified_table() {
        assert_eq!(power_of_two_class(1), 4 << 10);
        assert_eq!(power_of_two_class(4 << 10), 4 << 10);
        assert_eq!(power_of_two_class((4 << 10) + 1), 8 << 10);
        for class in POWER_OF_TWO_CLASSES {
            assert_eq!(power_of_two_class(*class), *class);
        }
    }

    /// Falsification probe `A-13`: exercise every class boundary from both sides.
    #[test]
    fn every_class_boundary_is_stable_from_both_sides() {
        for profile in [Profile::PowerOfTwo, Profile::Padme] {
            for exponent in 12..22u32 {
                let boundary = 1usize << exponent;
                for offset in [-1isize, 0, 1] {
                    let len = boundary.saturating_add_signed(offset);
                    let class = profile.class_for(len);
                    assert!(class >= len, "class {class} below length {len}");
                    assert!(class >= MIN_CLASS);
                    // Idempotence: padding an already-classed length is a no-op.
                    assert_eq!(profile.class_for(class), class);
                }
            }
        }
    }

    #[test]
    fn padme_overhead_stays_under_twelve_percent() {
        for len in (5000..(1 << 21)).step_by(997) {
            let ratio = overhead_ratio(Profile::Padme, len);
            assert!(ratio <= 0.12, "padme overhead {ratio} at length {len}");
        }
    }

    #[test]
    fn padme_is_never_worse_than_power_of_two() {
        for len in (0..(1 << 22)).step_by(1021) {
            assert!(Profile::Padme.class_for(len) <= Profile::PowerOfTwo.class_for(len));
        }
    }

    #[test]
    fn round_trip_for_representative_lengths() {
        for profile in [Profile::PowerOfTwo, Profile::Padme] {
            for len in [0usize, 1, 4095, 4096, 4097, 100_000, 1 << 20] {
                let payload: Vec<u8> = (0..len)
                    .map(|index| u8::try_from(index % 251).unwrap())
                    .collect();
                let padded = pad(profile, &payload).unwrap();
                assert_eq!(padded.len(), profile.class_for(len + LENGTH_PREFIX));
                assert_eq!(unpad(&padded).unwrap(), payload.as_slice());
            }
        }
    }

    /// §6.2.7: a shortened or hidden revision must not shrink its class.
    #[test]
    fn a_floor_prevents_the_class_from_shrinking() {
        let long = vec![0xAAu8; 200_000];
        let padded_long = pad(Profile::PowerOfTwo, &long).unwrap();

        let short = b"redacted";
        let naive = pad(Profile::PowerOfTwo, short).unwrap();
        assert!(
            naive.len() < padded_long.len(),
            "the test premise requires a visible shrink"
        );

        let floored = pad_with_floor(Profile::PowerOfTwo, short, padded_long.len()).unwrap();
        assert_eq!(floored.len(), padded_long.len());
        assert_eq!(unpad(&floored).unwrap(), short);
    }

    #[test]
    fn non_zero_padding_is_rejected() {
        let mut padded = pad(Profile::PowerOfTwo, b"payload").unwrap();
        let last = padded.len() - 1;
        padded[last] = 1;
        assert_eq!(unpad(&padded), Err(PaddingError::NonZeroPadding));
    }

    #[test]
    fn an_inconsistent_length_prefix_is_rejected() {
        let mut padded = pad(Profile::PowerOfTwo, b"payload").unwrap();
        padded[..LENGTH_PREFIX].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(unpad(&padded), Err(PaddingError::Inconsistent));
        assert_eq!(unpad(&[0u8; 2]), Err(PaddingError::Malformed));
    }

    #[test]
    fn oversized_payloads_are_refused() {
        let oversized = vec![0u8; MAX_PAYLOAD + 1];
        assert!(matches!(
            pad(Profile::PowerOfTwo, &oversized),
            Err(PaddingError::TooLarge { .. })
        ));
    }

    #[test]
    fn padding_hides_length_within_a_class() {
        // Two different plaintext lengths in the same class are indistinguishable
        // by ciphertext length, which is the entire claim padding makes.
        let a = pad(Profile::PowerOfTwo, &[0u8; 100]).unwrap();
        let b = pad(Profile::PowerOfTwo, &[0u8; 3000]).unwrap();
        assert_eq!(a.len(), b.len());
    }

    #[test]
    fn profiles_round_trip() {
        for profile in [Profile::PowerOfTwo, Profile::Padme] {
            assert_eq!(
                Profile::from_canonical(&profile.to_canonical()).unwrap(),
                profile
            );
        }
        let mut writer = Writer::new();
        writer.uint(9);
        assert!(Profile::from_canonical(&writer.into_vec()).is_err());
    }
}
