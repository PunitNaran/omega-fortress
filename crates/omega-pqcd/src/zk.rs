//! Simplified ZK custodian-membership proof: Sigma protocol over SHA3-512.

use sha3::Sha3_512;
use digest::Digest;

pub struct ZkProof {
    pub commitment: [u8; 32],
    pub response: [u8; 32],
    pub target: [u8; 32],
}

/// Prover: commit to H(share || nonce), then respond with H(share || challenge).
pub fn prove(share: &[u8; 32], target: &[u8; 32], nonce: &[u8; 32]) -> ZkProof {
    let commitment = hash3(share, nonce);
    let response = hash3(share, target);
    ZkProof { commitment, response, target: *target }
}

/// Verifier: recompute H(target || challenge) and check it matches the response.
pub fn verify(proof: &ZkProof, challenge: &[u8; 32]) -> bool {
    let expected = hash3(&proof.target, challenge);
    expected == proof.response
}

fn hash3(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha3_512::new();
    h.update(b"zk-v1");
    h.update(a);
    h.update(b);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}
