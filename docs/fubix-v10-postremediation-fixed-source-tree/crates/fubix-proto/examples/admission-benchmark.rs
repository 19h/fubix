//! Minimal benchmark harness for the actual protocol-v10 BLAKE3 admission path.
//!
//! This is intentionally dependency-free so the same source can be run on each
//! candidate desktop/server target. Browser, phone, GPU, and ASIC measurements
//! still require those real execution environments; a desktop result must not
//! be presented as their performance.

use std::hint::black_box;
use std::time::Instant;

use fubix_proto::crypto::pow::{Challenge, solve, verify};

const VERIFY_ITERATIONS: u64 = 100_000;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("difficulty,solve_evaluations,solve_ms,solve_mhash_per_s,verify_ns");
    for difficulty in [8_u8, 12, 16, 20] {
        let challenge = Challenge::new([difficulty; 32], difficulty);
        let maximum = 1_u64 << u32::from(difficulty.saturating_add(4).min(28));
        let started = Instant::now();
        let Some(solution) = solve(&challenge, maximum) else {
            return Err(format!(
                "no solution for difficulty {difficulty} in {maximum} evaluations"
            )
            .into());
        };
        let solve_time = started.elapsed();
        let evaluations = solution.nonce.saturating_add(1);
        let evaluations_f64 = f64::from(u32::try_from(evaluations)?);
        let solve_rate = evaluations_f64 / solve_time.as_secs_f64() / 1_000_000.0;

        let started = Instant::now();
        for _ in 0..VERIFY_ITERATIONS {
            if !verify(black_box(&challenge), black_box(&solution)) {
                return Err("solver returned an invalid solution".into());
            }
        }
        let verify_ns = started.elapsed().as_nanos() / u128::from(VERIFY_ITERATIONS);
        println!(
            "{difficulty},{evaluations},{:.3},{solve_rate:.3},{verify_ns}",
            solve_time.as_secs_f64() * 1_000.0,
        );
    }
    Ok(())
}
