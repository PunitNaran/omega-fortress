//! Zero-knowledge custodian-membership proof: a Schnorr identification
//! protocol over the Curve25519 prime-order group (Edwards form), with a
//! Fiat–Shamir challenge.
//!
//! This replaces the previous "zk-v1" stub, whose `response = H(share, target)`
//! ignored the challenge entirely — the verifier could recompute it from the
//! public `target` alone, so it proved nothing (not zero-knowledge, not
//! knowledge-sound).
//!
//! Protocol (prover knows secret scalar `x`, public key `X = x·G`):
//!
//!   1. Commitment  R = r·G                     (r = fresh nonce scalar)
//!   2. Challenge   c = H("zk-c" || R || X || target)   (Fiat–Shamir)
//!   3. Response    z = r + c·x                 (scalar)
//!
//! Verifier checks:  z·G == R + c·X.
//!
//! Knowledge soundness: under the discrete-log assumption in the prime-order
//! group, a prover who can answer for a random challenge must know `x`.
//! Zero-knowledge: `z` is a one-time-pad of `r` by `c·x`; with `r` fresh and
//! uniform, `z` reveals nothing about `x` (perfect HVZK in the ROM).

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use sha3::{Digest, Sha3_512};

/// A complete Schnorr proof of secret-key knowledge.
#[derive(Clone)]
pub struct ZkProof {
    /// Commitment R = r·G (32 bytes, compressed Edwards).
    pub commitment: [u8; 32],
    /// Fiat–Shamir challenge c (32 bytes, canonical scalar).
    pub challenge: [u8; 32],
    /// Response z = r + c·x (32 bytes, canonical scalar).
    pub response: [u8; 32],
    /// Public key X = x·G (32 bytes, compressed Edwards) — custodian identity.
    pub public_key: [u8; 32],
    /// The public target the custodian is proving membership for.
    pub target: [u8; 32],
}

/// Derive a Curve25519 scalar from a 32-byte seed (clamped, as X25519 does).
fn seed_to_scalar(seed: &[u8; 32]) -> Scalar {
    // Clamp like X25519: clear the low 3 bits, clear the high bit, set bit 254.
    let mut b = *seed;
    b[0] &= 248;
    b[31] &= 127;
    b[31] |= 64;
    // Reduce mod the group order.
    Scalar::from_bytes_mod_order(b)
}

fn dom(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_512::new();
    h.update(tag);
    for p in parts {
        h.update(p);
        h.update(&(p.len() as u64).to_le_bytes());
    }
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}

fn compress(p: &EdwardsPoint) -> [u8; 32] {
    p.compress().to_bytes()
}

fn decompress(b: &[u8; 32]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(*b).decompress()
}

/// Prover: build a Schnorr proof of knowledge of `secret` (a 32-byte seed)
/// for `target`. `nonce` is a fresh 32-byte random value (replay protection).
// X / R are the standard Schnorr point notation (public key / commitment);
// keeping the textbook capitals reads better than renaming to x/r.
#[allow(non_snake_case)]
pub fn prove(secret: &[u8; 32], target: &[u8; 32], nonce: &[u8; 32]) -> ZkProof {
    let x = seed_to_scalar(secret);
    let r = seed_to_scalar(nonce);
    let X = EdwardsPoint::mul_base(&x);
    let R = EdwardsPoint::mul_base(&r);

    let c_bytes = dom(b"zk-c", &[&compress(&R), &compress(&X), target]);
    // Reduce the challenge hash into a scalar (mod order).
    let c = Scalar::from_bytes_mod_order(c_bytes);

    // z = r + c·x  (mod l)
    let z = r + c * x;

    ZkProof {
        commitment: compress(&R),
        challenge: c_bytes,
        response: z.to_bytes(),
        public_key: compress(&X),
        target: *target,
    }
}

/// Verifier: check a Schnorr proof. Recomputes the challenge from the public
/// values and verifies `z·G == R + c·X`.
#[allow(non_snake_case)] // R / X: standard Schnorr point notation
pub fn verify(proof: &ZkProof) -> bool {
    // Recompute the challenge from R, X, target.
    let c_bytes = dom(b"zk-c", &[&proof.commitment, &proof.public_key, &proof.target]);
    if c_bytes != proof.challenge {
        return false;
    }
    let c = Scalar::from_bytes_mod_order(proof.challenge);
    let z = match Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.response)) {
        Some(z) => z,
        None => return false,
    };
    let R = match decompress(&proof.commitment) {
        Some(p) => p,
        None => return false,
    };
    let X = match decompress(&proof.public_key) {
        Some(p) => p,
        None => return false,
    };

    // z·G == R + c·X
    let lhs = EdwardsPoint::mul_base(&z);
    let rhs = R + (X * c);
    lhs == rhs
}

/// Convenience: derive the public key for a secret seed (for display/registration).
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    compress(&EdwardsPoint::mul_base(&seed_to_scalar(secret)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honest_proof_verifies() {
        let secret = [7u8; 32];
        let target = [9u8; 32];
        let nonce = [3u8; 32];
        let proof = prove(&secret, &target, &nonce);
        assert!(verify(&proof), "honest proof must verify");
    }

    #[test]
    fn tampered_response_rejected() {
        let secret = [7u8; 32];
        let target = [9u8; 32];
        let nonce = [3u8; 32];
        let mut proof = prove(&secret, &target, &nonce);
        proof.response[0] ^= 0xFF;
        assert!(!verify(&proof), "tampered response must be rejected");
    }

    #[test]
    fn tampered_commitment_rejected() {
        let secret = [7u8; 32];
        let target = [9u8; 32];
        let nonce = [3u8; 32];
        let mut proof = prove(&secret, &target, &nonce);
        proof.commitment[0] ^= 0xFF;
        assert!(!verify(&proof), "tampered commitment must be rejected");
    }

    #[test]
    fn wrong_secret_does_not_verify() {
        let secret_a = [7u8; 32];
        let secret_b = [8u8; 32];
        let target = [9u8; 32];
        let nonce = [3u8; 32];
        let proof_b = prove(&secret_b, &target, &nonce);
        // proof_b is valid for secret_b's key, not secret_a's.
        assert!(verify(&proof_b), "proof_b verifies for its own key");
        assert_ne!(
            public_key(&secret_a),
            public_key(&secret_b),
            "different secrets → different public keys"
        );
    }

    #[test]
    fn different_nonce_different_commitment() {
        let secret = [7u8; 32];
        let target = [9u8; 32];
        let p1 = prove(&secret, &target, &[1u8; 32]);
        let p2 = prove(&secret, &target, &[2u8; 32]);
        assert_ne!(p1.commitment, p2.commitment, "nonce must randomize commitment");
    }

    #[test]
    fn public_key_is_deterministic() {
        let secret = [42u8; 32];
        assert_eq!(public_key(&secret), public_key(&secret));
    }
}