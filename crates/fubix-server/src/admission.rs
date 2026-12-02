//! Anonymous admission control (§21, `R-QUOTA-01`) and global egress budgets.
//!
//! A content-blind write service that anyone may write to is a free storage and
//! bandwidth primitive. This module enforces:
//!
//! 1. **Size-weighted, object-bound, one-use BLAKE3 proof of work**:
//!    each challenge is MAC-bound to `(time_bucket, locator, body_hash, stored_bytes)`,
//!    verified in one hash, and recorded in a bounded rotating two-bucket spent set
//!    so a solved puzzle cannot be replayed across its 2-bucket validity window.
//! 2. **Global egress bandwidth budget**: a process-wide token bucket bounding
//!    sustained and burst outbound bytes on `/fetch` and static shell delivery
//!    without tracking client addresses.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::Instant;

use fubix_proto::crypto::{Digest, SymmetricKey, hash, kdf, pow};
use fubix_proto::ids::Locator;
use fubix_proto::time::Timestamp;
use fubix_proto::wire::{Admission, QuotaResponse, RejectionCode};

use crate::config::AdmissionConfig;

/// Bounded rotating two-bucket set enforcing one-use proof-of-work solutions.
#[derive(Debug)]
struct SpentSolutions {
    current_bucket: u64,
    current: BTreeSet<[u8; 32]>,
    previous: BTreeSet<[u8; 32]>,
    max_entries_per_bucket: usize,
}

impl SpentSolutions {
    fn new(max_entries: usize) -> Self {
        Self {
            current_bucket: 0,
            current: BTreeSet::new(),
            previous: BTreeSet::new(),
            max_entries_per_bucket: max_entries.max(1024),
        }
    }

    /// Atomically marks `(bucket, challenge.seed, solution.nonce)` as spent.
    ///
    /// Returns `false` if already spent (replay) or if the current bucket's
    /// spent-tracking table has reached its bounded memory ceiling (fail closed).
    fn spend(&mut self, bucket: u64, challenge: &pow::Challenge, solution: pow::Solution) -> bool {
        if bucket > self.current_bucket {
            if bucket == self.current_bucket.saturating_add(1) {
                self.previous = core::mem::take(&mut self.current);
            } else {
                self.previous.clear();
                self.current.clear();
            }
            self.current_bucket = bucket;
        }
        let token = hash::tagged(
            fubix_proto::labels::POW_CHALLENGE,
            &[
                &bucket.to_be_bytes(),
                &challenge.seed,
                &[challenge.difficulty],
                &solution.nonce.to_be_bytes(),
            ],
        )
        .to_bytes();

        if self.current.contains(&token) || self.previous.contains(&token) {
            return false;
        }
        if bucket == self.current_bucket {
            if self.current.len() >= self.max_entries_per_bucket {
                return false;
            }
            self.current.insert(token)
        } else if bucket.saturating_add(1) == self.current_bucket {
            if self.previous.len() >= self.max_entries_per_bucket {
                return false;
            }
            self.previous.insert(token)
        } else {
            false
        }
    }
}

/// Process-wide egress token bucket (zero per-IP state).
#[derive(Debug)]
pub struct EgressBudget {
    inner: Option<Mutex<TokenBucket>>,
}

#[derive(Debug)]
struct TokenBucket {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    available_bytes: f64,
    last_refill: Instant,
}

impl EgressBudget {
    /// Builds an egress budget from optional sustained rate and burst bytes.
    pub fn new(bytes_per_sec: Option<u64>, burst_bytes: Option<u64>) -> Self {
        let Some(rate) = bytes_per_sec.filter(|&r| r > 0) else {
            return Self { inner: None };
        };
        let burst = burst_bytes
            .unwrap_or_else(|| rate.saturating_mul(2))
            .max(rate)
            .max(4 << 20);
        #[expect(clippy::cast_precision_loss, reason = "token bucket capacity")]
        let initial = burst as f64;
        Self {
            inner: Some(Mutex::new(TokenBucket {
                rate_bytes_per_sec: rate,
                burst_bytes: burst,
                available_bytes: initial,
                last_refill: Instant::now(),
            })),
        }
    }

    /// Attempts to consume `bytes` from the global egress budget.
    pub fn try_consume(&self, bytes: usize) -> bool {
        let Some(lock) = &self.inner else {
            return true;
        };
        let Ok(mut bucket) = lock.lock() else {
            return false;
        };
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.last_refill = now;
        #[expect(clippy::cast_precision_loss, reason = "token bucket refill arithmetic")]
        let refilled = bucket.available_bytes + elapsed * (bucket.rate_bytes_per_sec as f64);
        #[expect(clippy::cast_precision_loss, reason = "token bucket cap")]
        let cap = bucket.burst_bytes as f64;
        bucket.available_bytes = refilled.min(cap);

        #[expect(clippy::cast_precision_loss, reason = "byte cost comparison")]
        let cost = bytes as f64;
        if bucket.available_bytes >= cost {
            bucket.available_bytes -= cost;
            true
        } else {
            false
        }
    }
}

/// The server's admission policy.
#[derive(Debug)]
pub struct AdmissionPolicy {
    secret: SymmetricKey,
    config: AdmissionConfig,
    spent: Mutex<SpentSolutions>,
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
    pub fn new(config: AdmissionConfig) -> Result<Self, fubix_proto::crypto::RandomError> {
        let max_spent = config.max_spent_pow_entries;
        Ok(Self {
            secret: SymmetricKey::random()?,
            config,
            spent: Mutex::new(SpentSolutions::new(max_spent)),
        })
    }

    /// Builds a policy with a caller-supplied secret, for deterministic tests.
    pub fn with_secret(config: AdmissionConfig, secret: SymmetricKey) -> Self {
        let max_spent = config.max_spent_pow_entries;
        Self {
            secret,
            config,
            spent: Mutex::new(SpentSolutions::new(max_spent)),
        }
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

    /// Evaluates admission at the calibrated cost for the payload size,
    /// enforcing strict one-use spending within the active challenge buckets.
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
                let matched_bucket =
                    [current, current.saturating_sub(1)]
                        .into_iter()
                        .find(|&bucket| {
                            self.challenge_at(bucket, locator, body, stored_bytes) == *challenge
                        });
                let Some(bucket) = matched_bucket else {
                    return Verdict::Challenge(Box::new(self.challenge_for_size(
                        locator,
                        body,
                        stored_bytes,
                        now,
                    )));
                };
                if !pow::verify(challenge, solution) {
                    return Verdict::Refused(RejectionCode::Admission);
                }
                let Ok(mut spent) = self.spent.lock() else {
                    return Verdict::Refused(RejectionCode::Admission);
                };
                if !spent.spend(bucket, challenge, *solution) {
                    return Verdict::Refused(RejectionCode::Admission);
                }
                Verdict::Admitted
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
            ..AdmissionConfig::default()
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
    fn a_solved_challenge_is_admitted_once_and_replay_is_refused() {
        let policy = policy(4);
        let locator = Locator::from_bytes([1; 32]);
        let challenge = policy.challenge(locator, body("a"), NOW);
        let solution = pow::solve(&challenge, 4096).expect("solvable at this difficulty");
        let admission = Admission::ProofOfWork {
            challenge,
            solution,
        };
        assert_eq!(
            policy.evaluate(&admission, locator, body("a"), NOW),
            Verdict::Admitted
        );
        assert_eq!(
            policy.evaluate(&admission, locator, body("a"), NOW),
            Verdict::Refused(RejectionCode::Admission)
        );
    }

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

        assert!(matches!(
            policy.evaluate(&admission, Locator::from_bytes([2; 32]), body("a"), NOW),
            Verdict::Challenge(_)
        ));
        assert!(matches!(
            policy.evaluate(&admission, locator, body("b"), NOW),
            Verdict::Challenge(_)
        ));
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

    #[test]
    fn egress_budget_throttles_once_burst_is_exhausted() {
        let budget = EgressBudget::new(Some(1024), Some(4 << 20));
        assert!(budget.try_consume(4 << 20));
        assert!(!budget.try_consume(1024));
    }
}
