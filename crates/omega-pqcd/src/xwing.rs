//! X-Wing HPKE combiner: combines three KEM shared secrets into one 32-byte key.
//! Pattern: domain-separated SHA3-512 hash of length-bound inputs.
//!
//! Hardened (v3.1): each input is absorbed with its byte length prepended
//! (`len ‖ data`), so the combiner is injective over the input triple — two
//! different (ecdh, mlkem, hqc) tuples can never collide to the same combined
//! key via concatenation malleability. This matches the X-Wing / HPKE
//! expand-with-info domain-separation discipline.
use sha3::Sha3_512;
use digest::Digest;

/// Combine 3 independent KEM shared secrets into one 32-byte key.
/// X-Wing: domain-separated SHA3-512 over length-bound inputs.
pub fn xwing_combine(ecdh: &[u8; 32], mlkem_ss: &[u8], hqc_ss: &[u8]) -> [u8; 32] {
    let mut h = Sha3_512::new();
    h.update(b"xwing-v1");
    absorb(&mut h, ecdh);
    absorb(&mut h, mlkem_ss);
    absorb(&mut h, hqc_ss);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}

/// Absorb a length-bound chunk: 8-byte big-endian length ‖ data.
fn absorb(h: &mut Sha3_512, data: &[u8]) {
    h.update(&(data.len() as u64).to_be_bytes());
    h.update(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xwing_deterministic() {
        let a = xwing_combine(&[1u8; 32], b"mlkem-ss", b"hqc-ss");
        let b = xwing_combine(&[1u8; 32], b"mlkem-ss", b"hqc-ss");
        assert_eq!(a, b, "same inputs must give same key");
    }

    #[test]
    fn xwing_input_order_matters() {
        let a = xwing_combine(&[1u8; 32], b"mlkem", b"hqc");
        let b = xwing_combine(&[1u8; 32], b"hqc", b"mlkem");
        assert_ne!(a, b, "swapping PQC secrets must change the key");
    }

    #[test]
    fn xwing_length_binding_prevents_concat_malleability() {
        // ("ab", "c") and ("a", "bc") must NOT collide — the old unbound
        // hash would have produced the same digest for both.
        let a = xwing_combine(&[0u8; 32], b"ab", b"c");
        let b = xwing_combine(&[0u8; 32], b"a", b"bc");
        assert_ne!(a, b, "length-bound absorption must prevent concatenation collisions");
    }

    #[test]
    fn xwing_differs_from_unbound_hash() {
        // Regression: the hardened combiner must differ from the old
        // unbound SHA3-512(tag ‖ ecdh ‖ mlkem ‖ hqc) so old combined keys
        // are not silently re-derived.
        use sha3::Sha3_512;
        use digest::Digest;
        let mut old = Sha3_512::new();
        old.update(b"xwing-v1");
        old.update(&[7u8; 32]);
        old.update(b"mlkem");
        old.update(b"hqc");
        let old_key = &old.finalize()[..32];
        let new_key = xwing_combine(&[7u8; 32], b"mlkem", b"hqc");
        assert_ne!(&new_key[..], old_key, "hardened combiner must not match the old unbound derivation");
    }

    /// Cross-implementation KAT: the combined key must match the value
    /// produced independently by Python's hashlib (SHA3-512, same
    /// length-bound absorption). This proves the Rust SHA3-512 + absorption
    /// is correct against a second implementation, not just self-consistent.
    #[test]
    fn xwing_matches_python_hashlib_reference() {
        let ecdh: [u8; 32] = {
            let mut a = [0u8; 32];
            for (i, b) in a.iter_mut().enumerate() { *b = i as u8; }
            a
        };
        let key = xwing_combine(&ecdh, b"mlkem-shared-secret", b"hqc-shared-secret");
        // Golden value computed by Python hashlib.sha3_512 with the same
        // length-bound absorption (independent implementation).
        let expected = hex_decode(
            "3a7b10d52d57b8df6c9a1845f04223c15afd8aa990a0ad58649e40d0977d124a",
        );
        assert_eq!(key, expected, "Rust X-Wing must match the independent Python reference");
    }

    /// Minimal hex decoder (avoids adding a `hex` dependency for one test).
    fn hex_decode(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, pair) in s.as_bytes().chunks(2).enumerate() {
            let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
            out[i] = hi << 4 | lo;
        }
        out
    }
}
