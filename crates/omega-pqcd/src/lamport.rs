//! Lamport-Diffie one-time signature (WOTS-16 style), SHA3-256 chains.
//!
//! A message is hashed to 8 bytes (64 bits), each bit selects a chain index.
//! The signature is 64 chain values (one per bit) at the depth equal to the
//! bit count in the prefix (standard WOTS). One-time: a key signs exactly one
//! message; reusing it leaks the private chain roots.

use digest::Digest;
use sha3::Sha3_512;

/// Number of WOTS chains = 8 bits * 8 = 64 (one per bit of the 8-byte hash).
pub const CHAINS: usize = 64;
/// Each chain has 256 levels (8 bits of the message per chain).
pub const CHAIN_LEN: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LamportKey {
    pub pub_roots: [u8; CHAINS * 32],
    pub priv_leaves: [u8; CHAINS * 32],
}

/// Hash a message to 8 bytes via SHA3-512 (take first 8).
pub fn hash_msg(msg: &[u8]) -> [u8; 8] {
    let d = Sha3_512::digest(msg);
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

/// Copy the first 32 bytes of a slice into a `[u8; 32]`.
fn arr32(b: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&b[..32]);
    a
}

/// Build a WOTS key from 64 random 32-byte seeds (one per chain).
pub fn keygen(seeds: &[[u8; 32]; CHAINS]) -> LamportKey {
    let mut priv_leaves = [0u8; CHAINS * 32];
    let mut pub_roots = [0u8; CHAINS * 32];
    for (i, seed) in seeds.iter().enumerate() {
        // Leaf = seed; chain forward to root.
        let mut cur = *seed;
        priv_leaves[i * 32..(i + 1) * 32].copy_from_slice(&cur);
        for _ in 0..CHAIN_LEN {
            cur = arr32(&Sha3_512::digest(&cur));
        }
        pub_roots[i * 32..(i + 1) * 32].copy_from_slice(&cur);
    }
    LamportKey {
        pub_roots,
        priv_leaves,
    }
}

/// Sign an 8-byte message hash. Returns 64 * 32 bytes (one chain value per bit).
pub fn sign(hash: &[u8; 8], key: &LamportKey) -> [u8; CHAINS * 32] {
    let mut sig = [0u8; CHAINS * 32];
    for bit in 0..64 {
        let h = hash[bit / 8] >> (7 - bit % 8);
        let chain = bit / 8;
        let depth = h as usize; // 0..7
        // Walk the chain from the leaf `depth` times.
        let mut cur = arr32(&key.priv_leaves[chain * 32..(chain + 1) * 32]);
        for _ in 0..depth {
            cur = arr32(&Sha3_512::digest(&cur));
        }
        sig[bit * 32..(bit + 1) * 32].copy_from_slice(&cur);
    }
    sig
}

/// Verify a signature against the public roots.
pub fn verify(hash: &[u8; 8], sig: &[u8; CHAINS * 32], key: &LamportKey) -> bool {
    for bit in 0..64 {
        let h = hash[bit / 8] >> (7 - bit % 8);
        let chain = bit / 8;
        let depth = h as usize;
        let mut cur = arr32(&sig[bit * 32..(bit + 1) * 32]);
        // The root is `CHAIN_LEN` hashes above the leaf (keygen hashes CHAIN_LEN
        // times), so a value at `depth` is exactly (CHAIN_LEN - depth) steps
        // from the root. Walking fewer (e.g. CHAIN_LEN-1-depth) lands one level
        // short and a valid signature would be rejected.
        for _ in 0..(CHAIN_LEN - depth) {
            cur = arr32(&Sha3_512::digest(&cur));
        }
        if cur != arr32(&key.pub_roots[chain * 32..(chain + 1) * 32]) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeds() -> [[u8; 32]; CHAINS] {
        let mut a = [[0u8; 32]; CHAINS];
        for (i, s) in a.iter_mut().enumerate() {
            for (j, b) in s.iter_mut().enumerate() {
                *b = (i * 32 + j) as u8;
            }
        }
        a
    }

    #[test]
    fn sign_verify_round_trip() {
        let key = keygen(&seeds());
        let msg = b"one-time message for the vault";
        let h = hash_msg(msg);
        let sig = sign(&h, &key);
        assert!(verify(&h, &sig, &key), "valid signature must verify");
    }

    #[test]
    fn wrong_message_fails() {
        let key = keygen(&seeds());
        let h = hash_msg(b"alpha");
        let sig = sign(&h, &key);
        let h2 = hash_msg(b"beta");
        assert!(!verify(&h2, &sig, &key), "different msg must not verify");
    }

    #[test]
    fn tampered_sig_fails() {
        let key = keygen(&seeds());
        let h = hash_msg(b"gamma");
        let mut sig = sign(&h, &key);
        sig[0] ^= 0x01;
        assert!(!verify(&h, &sig, &key), "tampered sig must fail");
    }
}
