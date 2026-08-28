//! Access to the operating-system CSPRNG.
//!
//! Assumption `A-03` requires that root secrets carry 256 bits of CSPRNG entropy.
//! Randomness failures are surfaced as errors rather than panics so that a
//! caller in a constrained environment fails closed instead of proceeding with
//! predictable material.

/// The operating-system entropy source was unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the operating-system entropy source is unavailable")]
pub struct RandomError;

impl From<getrandom::Error> for RandomError {
    fn from(_: getrandom::Error) -> Self {
        Self
    }
}

/// Fills `destination` with cryptographically secure random bytes.
pub fn random_bytes(destination: &mut [u8]) -> Result<(), RandomError> {
    getrandom::fill(destination).map_err(RandomError::from)
}

/// Returns `N` cryptographically secure random bytes.
pub fn random_array<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut out = [0u8; N];
    random_bytes(&mut out)?;
    Ok(out)
}

/// Returns a uniformly random `u64`.
pub fn random_u64() -> Result<u64, RandomError> {
    random_array::<8>().map(u64::from_be_bytes)
}

/// Returns a uniformly random value in `0..bound`, without modulo bias.
///
/// Used for upload jitter and cover scheduling, where a biased distribution
/// would itself be a fingerprint.
pub fn random_below(bound: u64) -> Result<u64, RandomError> {
    if bound <= 1 {
        return Ok(0);
    }
    // Rejection sampling against the largest multiple of `bound` that fits.
    let zone = u64::MAX.wrapping_sub(u64::MAX.wrapping_rem(bound));
    loop {
        let candidate = random_u64()?;
        if candidate < zone {
            return Ok(candidate.wrapping_rem(bound));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_arrays_differ() {
        let a = random_array::<32>().unwrap();
        let b = random_array::<32>().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn bounded_random_respects_bound() {
        for bound in [1u64, 2, 3, 7, 1000] {
            for _ in 0..64 {
                assert!(random_below(bound).unwrap() < bound.max(1));
            }
        }
        assert_eq!(random_below(0).unwrap(), 0);
    }
}
