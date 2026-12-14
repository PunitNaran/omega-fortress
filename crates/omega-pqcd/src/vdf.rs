//! Sequential time-lock: an iterated SHA3-512 chain.
//!
//! This is a *time-lock puzzle*, not a prover-efficient verifiable delay
//! function (VDF). The distinction matters:
//!
//!   • A true VDF (Wesolowski, class-group) has **prover efficiency**: the
//!     verifier checks the output in O(1) via a short proof, while the prover
//!     spends T seconds. That requires group arithmetic (RSA/class groups).
//!   • This module is a **sequential hash chain**: computing it takes ~T hash
//!     rounds, and *verifying* it also takes ~T rounds (recompute + compare).
//!     There is no prover-efficiency shortcut.
//!
//! For the time-capsule use case (seal a payload so it can't be opened until
//! `delay` rounds have elapsed), sequentiality is exactly what's wanted: the
//! opener must burn the same T seconds to recompute. A prover-efficient VDF
//! would be overkill here — and the spec's "Wesolowski-style" label was
//! inaccurate, so this file now says plainly what it is.
//!
//! Upgrade path: if a prover-efficient VDF is ever needed (e.g. to verify a
//! capsule opening in O(1)), swap to a class-group Wesolowski VDF. That is a
//! separate primitive with different security assumptions.

use sha3::{Digest, Sha3_512};

/// Compute the time-lock output: `n` sequential SHA3-512 rounds from `input`.
/// Deterministic: same input + n → same output. Opening a capsule requires
/// recomputing this, which burns ~n rounds of work.
pub fn compute(input: &[u8], n: u64) -> Vec<u8> {
    let mut state = Sha3_512::digest(input);
    for _ in 0..n {
        state = Sha3_512::digest(&state);
    }
    state.to_vec()
}

/// Verify by recomputing the chain and comparing. Note: this is O(n), not O(1)
/// — a true VDF would verify in constant time via a proof. For a time-lock
/// capsule that's acceptable (the opener already paid the T cost to open).
pub fn verify(input: &[u8], n: u64, result: &[u8]) -> bool {
    // Constant-time comparison to avoid timing side-channels on the digest.
    let computed = compute(input, n);
    if computed.len() != result.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in computed.iter().zip(result.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic() {
        let a = compute(b"seed", 100);
        let b = compute(b"seed", 100);
        assert_eq!(a, b, "same input + n must give same output");
    }

    #[test]
    fn different_n_different_output() {
        let a = compute(b"seed", 100);
        let b = compute(b"seed", 101);
        assert_ne!(a, b, "different round count must differ");
    }

    #[test]
    fn verify_accepts_correct() {
        let out = compute(b"capsule", 50);
        assert!(verify(b"capsule", 50, &out));
    }

    #[test]
    fn verify_rejects_wrong() {
        let out = compute(b"capsule", 50);
        assert!(!verify(b"capsule", 51, &out), "wrong n must fail");
        assert!(!verify(b"other", 50, &out), "wrong input must fail");
        let mut bad = out.clone();
        bad[0] ^= 0xFF;
        assert!(!verify(b"capsule", 50, &bad), "tampered output must fail");
    }

    #[test]
    fn output_is_64_bytes() {
        let out = compute(b"x", 1);
        assert_eq!(out.len(), 64, "SHA3-512 output is 64 bytes");
    }
}