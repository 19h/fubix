//! Cheap-to-verify proof of work for anonymous admission control.
//!
//! §21 requires structural anti-abuse controls for a service that cannot inspect
//! what it stores. Proof of work is the fallback that needs no issuer, no
//! attester, and therefore no issuance metadata at all: a client that wants to
//! create an object burns CPU time instead. It taxes honest phones more than it
//! taxes a botnet and is only an anti-abuse speed bump. It is the only anonymous
//! admission mechanism implemented by protocol v10.
//!
//! The client searches for a nonce whose domain-separated BLAKE3 digest has the
//! requested zero-bit prefix. Verification is deliberately one fixed hash. A
//! hostile request can therefore never turn client-controlled cost fields into
//! server-side memory or CPU allocation. This is an anti-abuse speed bump, not
//! an equality claim between phones and dedicated hardware.
//!
//! The challenge is stateless: the server derives its seed by MAC-ing the coarse
//! time bucket under a server secret, so a challenge can be verified without
//! storing it, and cannot be minted by a client.

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::{crypto::hash, labels};

/// Largest difficulty a challenge may demand, in leading zero bits.
pub const MAX_DIFFICULTY: u8 = 32;

/// A proof-of-work challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    /// Server-derived seed binding the challenge to a time bucket.
    pub seed: [u8; 32],
    /// Required number of leading zero bits in the output.
    pub difficulty: u8,
}

impl Challenge {
    /// Builds a challenge with the default cost parameters.
    pub fn new(seed: [u8; 32], difficulty: u8) -> Self {
        Self {
            seed,
            difficulty: difficulty.min(MAX_DIFFICULTY),
        }
    }

    /// Expected number of hash evaluations to find a solution.
    pub fn expected_evaluations(&self) -> u64 {
        1u64.checked_shl(u32::from(self.difficulty))
            .unwrap_or(u64::MAX)
    }

    fn evaluate(&self, nonce: u64) -> [u8; 32] {
        hash::tagged(labels::POW_WORK, &[&self.seed, &nonce.to_be_bytes()]).to_bytes()
    }

    fn satisfied_by(&self, output: &[u8; 32]) -> bool {
        leading_zero_bits(output) >= u32::from(self.difficulty)
    }
}

impl Encode for Challenge {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).bytes(&self.seed);
        map.key(2).uint(u64::from(self.difficulty));
        map.finish();
    }
}

impl Decode for Challenge {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let seed = map.key(1)?.byte_array::<32>()?;
        let difficulty = map.key(2)?.u8()?;
        map.end()?;
        if difficulty > MAX_DIFFICULTY {
            return Err(codec::CodecError::Invalid(
                "proof-of-work difficulty out of range",
            ));
        }
        Ok(Self { seed, difficulty })
    }
}

/// A candidate solution to a [`Challenge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Solution {
    /// The nonce whose hash output satisfies the difficulty target.
    pub nonce: u64,
}

impl Encode for Solution {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(1);
        map.key(1).uint(self.nonce);
        map.finish();
    }
}

impl Decode for Solution {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let nonce = map.key(1)?.uint()?;
        map.end()?;
        Ok(Self { nonce })
    }
}

/// Searches for a solution, giving up after `max_attempts` evaluations.
///
/// The caller supplies the bound so that an interactive client can surface
/// progress and cancel, rather than blocking indefinitely on a difficulty the
/// server raised under load.
pub fn solve(challenge: &Challenge, max_attempts: u64) -> Option<Solution> {
    (0..max_attempts).find_map(|nonce| {
        challenge
            .satisfied_by(&challenge.evaluate(nonce))
            .then_some(Solution { nonce })
    })
}

/// Verifies a solution. Costs exactly one fixed-size BLAKE3 evaluation.
pub fn verify(challenge: &Challenge, solution: &Solution) -> bool {
    challenge.satisfied_by(&challenge.evaluate(solution.nonce))
}

fn leading_zero_bits(bytes: &[u8; 32]) -> u32 {
    let mut total = 0;
    for byte in bytes {
        total += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap(difficulty: u8) -> Challenge {
        Challenge {
            seed: [7u8; 32],
            difficulty,
        }
    }

    #[test]
    fn solve_then_verify() {
        let challenge = cheap(8);
        let solution = solve(&challenge, 4096).expect("a solution exists within the bound");
        assert!(verify(&challenge, &solution));
    }

    #[test]
    fn a_solution_does_not_transfer_between_challenges() {
        let challenge = cheap(6);
        let solution = solve(&challenge, 4096).expect("solvable");
        let other = Challenge {
            seed: [8u8; 32],
            ..challenge
        };
        assert!(!verify(&other, &solution));
    }

    #[test]
    fn zero_difficulty_is_satisfied_immediately() {
        let challenge = cheap(0);
        assert_eq!(solve(&challenge, 1), Some(Solution { nonce: 0 }));
        assert_eq!(challenge.expected_evaluations(), 1);
    }

    #[test]
    fn leading_zero_bits_counts_correctly() {
        let mut bytes = [0u8; 32];
        assert_eq!(leading_zero_bits(&bytes), 256);
        bytes[0] = 0b0000_1000;
        assert_eq!(leading_zero_bits(&bytes), 4);
        bytes[0] = 0;
        bytes[1] = 0b1000_0000;
        assert_eq!(leading_zero_bits(&bytes), 8);
    }

    #[test]
    fn challenges_and_solutions_round_trip() {
        let challenge = cheap(3);
        assert_eq!(
            Challenge::from_canonical(&challenge.to_canonical()).unwrap(),
            challenge
        );
        let solution = Solution { nonce: 12345 };
        assert_eq!(
            Solution::from_canonical(&solution.to_canonical()).unwrap(),
            solution
        );
    }

    #[test]
    fn out_of_range_difficulty_is_rejected_on_decode() {
        let mut writer = Writer::new();
        let mut map = writer.map(2);
        map.key(1).bytes(&[0u8; 32]);
        map.key(2).uint(u64::from(MAX_DIFFICULTY) + 1);
        map.finish();
        assert!(Challenge::from_canonical(&writer.into_vec()).is_err());
    }

    #[test]
    fn legacy_attacker_selected_cost_fields_are_rejected() {
        let mut writer = Writer::new();
        let mut map = writer.map(5);
        map.key(1).bytes(&[0u8; 32]);
        map.key(2).uint(1);
        map.key(3).uint(64);
        map.key(4).uint(1);
        map.key(5).uint(1);
        map.finish();
        assert!(Challenge::from_canonical(&writer.into_vec()).is_err());
    }
}
