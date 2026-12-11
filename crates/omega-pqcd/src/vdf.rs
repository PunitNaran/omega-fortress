//! Wesolowski-style VDF: sequential SHA3-512 chain.
//! ponytail: iterated hash, not true class-group exponentiation.
//! Upgrade path: swap to real Q(sqrt(-1)) class-group when a production VDF is needed.

use sha3::Sha3_512;
use digest::Digest;

/// Compute n sequential SHA3-512 rounds seeded from `input`.
/// Deterministic: same input + n → same output.
pub fn compute(input: &[u8], n: u64) -> Vec<u8> {
    let mut state = Sha3_512::digest(input);
    for _ in 0..n {
        state = Sha3_512::digest(&state);
    }
    state.to_vec()
}

/// Verify by recomputing and comparing.
pub fn verify(input: &[u8], n: u64, result: &[u8]) -> bool {
    compute(input, n) == result
}
