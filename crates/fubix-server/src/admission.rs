//! Anonymous admission control (§21, `R-QUOTA-01`).
//!
//! A content-blind write service that anyone may write to is a free storage and
//! bandwidth primitive. §5.1.5 and conflict `C9` both conclude that the only
//! controls available to such a service are structural, because it cannot look at
//! what it is storing. This module implements the one that needs no issuer at
//! all — a bounded BLAKE3 CPU puzzle — in a form that is *stateless* and *bound to the
//! specific object being created*. Verification has fixed cost: one BLAKE3
//! digest after exact comparison with a server-issued challenge.
//!
//! # Stateless, unforgeable, non-transferable
//!
//! ```text
//! seed = HMAC-SHA-256(server_secret,
//!            "fubix/pow-challenge-v10" || u64be(time_bucket) || locator || body_hash)
//! ```
//!
//! Three properties follow, and each closes a specific hole:
//!
//! * **Stateless.** The server stores nothing per challenge, so an attacker
//!   cannot exhaust memory by requesting challenges. Two buckets are accepted at
//!   any moment, so a puzzle solved just before a boundary is still valid.
//! * **Unforgeable.** The seed depends on a secret the client never sees, so a
//!   client cannot mint itself a zero-difficulty puzzle.
//! * **Non-transferable.** The seed depends on the locator and the body hash, so
//!   a solution admits exactly one creation of exactly one object. Solving once
//!   and replaying across thousands of creations — the obvious attack on a
//!   naive puzzle — does not work.
//!
//! # What it does not do
//!
//! Proof of work taxes an honest phone more than it taxes a botnet. This v10
//! implementation deliberately exposes only the admission mechanism it can
//! verify end to end; anonymous prepaid capacity is not a supported feature.

use fubix_proto::crypto::{Digest, SymmetricKey, kdf, pow};
use fubix_proto::ids::Locator;
use fubix_proto::time::Timestamp;
use fubix_proto::wire::{Admission, QuotaResponse, RejectionCode};

use crate::config::AdmissionConfig;

/// The server's admission policy.
#[derive(Debug)]
pub struct AdmissionPolicy {
    secret: SymmetricKey,
    config: AdmissionConfig,
}

/// The verdict on a create request's admission material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The request may proceed.
    Admitted,
    /// The request must present a solution to this puzzle.
    Challenge(Box<pow::Challenge>),
    /// The material was structurally wrong or already spent.
    Refused(RejectionCode),
}

impl AdmissionPolicy {
    /// Builds a policy with a freshly generated server secret.
    ///
    /// The secret is per-process and never persisted. Losing it on restart
    /// invalidates outstanding puzzles, which costs a client one extra round
    /// trip; persisting it would create a long-lived value whose seizure lets an
    /// adversary mint free admissions.
    pub fn new(config: AdmissionConfig) -> Result<Self, fubix_proto::crypto::RandomError> {
        Ok(Self {
            secret: SymmetricKey::random()?,
            config,
        })
    }

    /// Builds a policy with a caller-supplied secret, for deterministic tests.
    pub fn with_secret(config: AdmissionConfig, secret: SymmetricKey) -> Self {
        Self { secret, config }
    }

    /// The policy's configuration.
    pub const fn config(&self) -> &AdmissionConfig {
        &self.config
    }

    /// The quote a client receives from the quota endpoint.
    pub fn quote(&self) -> QuotaResponse {
        if self.config.require_admission {
            QuotaResponse::ProofOfWork {
                difficulty: self.config.proof_of_work_difficulty,
            }
        } else {
            QuotaResponse::Open
        }
    }

    fn bucket(&self, now: Timestamp) -> u64 {
        now.as_secs() / self.config.challenge_window_secs.max(1)
    }

    /// The challenge for one specific creation, in one time bucket.
    fn challenge_at(
        &self,
        bucket: u64,
        locator: Locator,
        body: Digest,
        stored_bytes: usize,
    ) -> pow::Challenge {
        let units = stored_bytes.max(1).div_ceil(64 * 1024);
        let size_bits = usize::BITS
            .saturating_sub(units.saturating_sub(1).leading_zeros())
            .min(8) as u8;
        let difficulty = self
            .config
            .proof_of_work_difficulty
            .saturating_add(size_bits)
            .min(pow::MAX_DIFFICULTY);
        let seed = kdf::hmac_sha256(
            self.secret.expose_slice(),
            &[
                fubix_proto::labels::POW_CHALLENGE,
                &bucket.to_be_bytes(),
                locator.as_bytes(),
                body.as_bytes(),
                &u64::try_from(stored_bytes)
                    .unwrap_or(u64::MAX)
                    .to_be_bytes(),
            ],
        );
        pow::Challenge { seed, difficulty }
    }

    /// The challenge a client should solve for this creation right now.
    pub fn challenge(&self, locator: Locator, body: Digest, now: Timestamp) -> pow::Challenge {
        self.challenge_at(self.bucket(now), locator, body, 1)
    }

    /// Issues an operation-size-weighted challenge for a stored payload.
    pub fn challenge_for_size(
        &self,
        locator: Locator,
        body: Digest,
        stored_bytes: usize,
        now: Timestamp,
    ) -> pow::Challenge {
        self.challenge_at(self.bucket(now), locator, body, stored_bytes)
    }

    /// Evaluates the admission material a create request carried.
    pub fn evaluate(
        &self,
        admission: &Admission,
        locator: Locator,
        body: Digest,
        now: Timestamp,
    ) -> Verdict {
        self.evaluate_for_size(admission, locator, body, 1, now)
    }

    /// Evaluates admission at the calibrated cost for the payload size.
    pub fn evaluate_for_size(
        &self,
        admission: &Admission,
        locator: Locator,
        body: Digest,
        stored_bytes: usize,
        now: Timestamp,
    ) -> Verdict {
        if !self.config.require_admission {
            return Verdict::Admitted;
        }
        match admission {
            Admission::None => Verdict::Challenge(Box::new(self.challenge_for_size(
                locator,
                body,
                stored_bytes,
                now,
            ))),
            Admission::ProofOfWork {
                challenge,
                solution,
            } => {
                // Exact equality is checked before proof verification. No field
                // controlled by the requester can select a verification cost.
                let current = self.bucket(now);
                let issued = [current, current.saturating_sub(1)]
                    .into_iter()
                    .any(|bucket| {
                        self.challenge_at(bucket, locator, body, stored_bytes) == *challenge
                    });
                if !issued {
                    return Verdict::Challenge(Box::new(self.challenge_for_size(
                        locator,
                        body,
                        stored_bytes,
                        now,
                    )));
                }
                if pow::verify(challenge, solution) {
                    Verdict::Admitted
                } else {
                    Verdict::Refused(RejectionCode::Admission)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(difficulty: u8) -> AdmissionPolicy {
        let config = AdmissionConfig {
            require_admission: true,
            proof_of_work_difficulty: difficulty,
            challenge_window_secs: 600,
        };
        AdmissionPolicy::with_secret(config, SymmetricKey::new([9; 32]))
    }

    const NOW: Timestamp = Timestamp::from_secs(1_700_000_000);

    fn body(text: &str) -> Digest {
        fubix_proto::wire::body_hash(text.as_bytes())
    }

    #[test]
    fn a_missing_admission_yields_a_challenge() {
        let policy = policy(4);
        let locator = Locator::from_bytes([1; 32]);
        let verdict = policy.evaluate(&Admission::None, locator, body("a"), NOW);
        let Verdict::Challenge(challenge) = verdict else {
            panic!("expected a challenge")
        };
        assert_eq!(challenge.difficulty, 4);
    }

    #[test]
    fn a_solved_challenge_is_admitted() {
        let policy = policy(4);
        let locator = Locator::from_bytes([1; 32]);
        let challenge = policy.challenge(locator, body("a"), NOW);
        let solution = pow::solve(&challenge, 4096).expect("solvable at this difficulty");
        assert_eq!(
            policy.evaluate(
                &Admission::ProofOfWork {
                    challenge,
                    solution
                },
                locator,
                body("a"),
                NOW
            ),
            Verdict::Admitted
        );
    }

    /// The binding is the point: a solution admits one object, not a flood.
    #[test]
    fn a_solution_does_not_transfer_to_another_object() {
        let policy = policy(4);
        let locator = Locator::from_bytes([1; 32]);
        let challenge = policy.challenge(locator, body("a"), NOW);
        let solution = pow::solve(&challenge, 4096).expect("solvable");
        let admission = Admission::ProofOfWork {
            challenge,
            solution,
        };

        // A different locator...
        assert!(matches!(
            policy.evaluate(&admission, Locator::from_bytes([2; 32]), body("a"), NOW),
            Verdict::Challenge(_)
        ));
        // ...or a different body...
        assert!(matches!(
            policy.evaluate(&admission, locator, body("b"), NOW),
            Verdict::Challenge(_)
        ));
        // ...gets a fresh puzzle.
    }

    #[test]
    fn a_client_cannot_choose_a_cheaper_puzzle() {
        let policy = policy(8);
        let locator = Locator::from_bytes([1; 32]);
        let mut cheap = policy.challenge(locator, body("a"), NOW);
        cheap.difficulty = 1;
        let solution = pow::solve(&cheap, 4096).expect("solvable");
        assert!(matches!(
            policy.evaluate(
                &Admission::ProofOfWork {
                    challenge: cheap,
                    solution
                },
                locator,
                body("a"),
                NOW
            ),
            Verdict::Challenge(_)
        ));
    }

    #[test]
    fn a_client_cannot_substitute_any_other_difficulty() {
        let policy = policy(4);
        let locator = Locator::from_bytes([1; 32]);
        let mut substituted = policy.challenge(locator, body("a"), NOW);
        substituted.difficulty = 5;
        let solution = pow::solve(&substituted, 4096).expect("solvable");
        assert!(matches!(
            policy.evaluate(
                &Admission::ProofOfWork {
                    challenge: substituted,
                    solution
                },
                locator,
                body("a"),
                NOW,
            ),
            Verdict::Challenge(_),
        ));
    }

    #[test]
    fn larger_payloads_receive_distinct_more_expensive_challenges() {
        let policy = policy(4);
        let locator = Locator::from_bytes([1; 32]);
        let digest = body("same canonical payload hash");
        let small = policy.challenge_for_size(locator, digest, 64 * 1024, NOW);
        let medium = policy.challenge_for_size(locator, digest, 128 * 1024, NOW);
        let capped = policy.challenge_for_size(locator, digest, usize::MAX, NOW);

        assert_eq!(small.difficulty, 4);
        assert_eq!(medium.difficulty, 5);
        assert_eq!(capped.difficulty, 12);
        assert_ne!(small.seed, medium.seed, "payload size is MAC-bound");
    }

    #[test]
    fn a_solution_does_not_transfer_between_payload_sizes() {
        let policy = policy(4);
        let locator = Locator::from_bytes([1; 32]);
        let digest = body("a");
        let challenge = policy.challenge_for_size(locator, digest, 64 * 1024, NOW);
        let solution = pow::solve(&challenge, 4096).expect("solvable");
        let admission = Admission::ProofOfWork {
            challenge,
            solution,
        };

        assert!(matches!(
            policy.evaluate_for_size(&admission, locator, digest, 128 * 1024, NOW),
            Verdict::Challenge(_)
        ));
    }

    #[test]
    fn a_forged_seed_is_not_accepted() {
        let policy = policy(2);
        let locator = Locator::from_bytes([1; 32]);
        let mut forged = policy.challenge(locator, body("a"), NOW);
        forged.seed = [0; 32];
        let solution = pow::solve(&forged, 4096).expect("solvable");
        assert!(matches!(
            policy.evaluate(
                &Admission::ProofOfWork {
                    challenge: forged,
                    solution
                },
                locator,
                body("a"),
                NOW
            ),
            Verdict::Challenge(_)
        ));
    }

    #[test]
    fn a_solution_survives_a_bucket_boundary_but_not_two() {
        let policy = policy(4);
        let locator = Locator::from_bytes([1; 32]);
        let challenge = policy.challenge(locator, body("a"), NOW);
        let solution = pow::solve(&challenge, 4096).expect("solvable");
        let admission = Admission::ProofOfWork {
            challenge,
            solution,
        };

        let one_window = Timestamp::from_secs(NOW.as_secs() + 600);
        assert_eq!(
            policy.evaluate(&admission, locator, body("a"), one_window),
            Verdict::Admitted
        );

        let two_windows = Timestamp::from_secs(NOW.as_secs() + 1_800);
        assert!(matches!(
            policy.evaluate(&admission, locator, body("a"), two_windows),
            Verdict::Challenge(_)
        ));
    }

    #[test]
    fn an_unsolved_challenge_is_refused_rather_than_reissued() {
        let policy = policy(24);
        let locator = Locator::from_bytes([1; 32]);
        let challenge = policy.challenge(locator, body("a"), NOW);
        assert_eq!(
            policy.evaluate(
                &Admission::ProofOfWork {
                    challenge,
                    solution: pow::Solution { nonce: 0 }
                },
                locator,
                body("a"),
                NOW
            ),
            Verdict::Refused(RejectionCode::Admission)
        );
    }

    #[test]
    fn an_open_deployment_admits_everything() {
        let config = AdmissionConfig {
            require_admission: false,
            ..AdmissionConfig::default()
        };
        let policy = AdmissionPolicy::with_secret(config, SymmetricKey::new([1; 32]));
        assert_eq!(policy.quote(), QuotaResponse::Open);
        assert_eq!(
            policy.evaluate(
                &Admission::None,
                Locator::from_bytes([1; 32]),
                body("a"),
                NOW
            ),
            Verdict::Admitted
        );
    }
}
