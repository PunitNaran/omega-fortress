//! X-Wing HPKE combiner: combines three KEM shared secrets into a 32-byte key.
//! Pattern: domain-separated SHA3-512 hash of ecdh || frodo_ss || hqc_ss.
use sha3::Sha3_512;
use digest::Digest;

/// Combine 3 independent KEM shared secrets into one 32-byte key.
/// X-Wing: the combiner is a domain-separated SHA3-512 hash.
pub fn xwing_combine(ecdh: &[u8; 32], frodo_ss: &[u8], hqc_ss: &[u8]) -> [u8; 32] {
    let mut h = Sha3_512::new();
    h.update(b"xwing-v1");
    h.update(ecdh);
    h.update(frodo_ss);
    h.update(hqc_ss);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}