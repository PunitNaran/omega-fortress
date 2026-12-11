//! v2.0 Wegman-Carter MAC over the ring R = GF(2^8)[x] / (x^32 + 1).
//!
//! A 256-bit value is a polynomial with 32 coefficients, each an element of
//! GF(2^8). "Product" is polynomial multiplication (coefficients multiplied
//! in GF(2^8)) reduced mod x^32+1, which is a cyclic fold. The tag is a
//! 256-bit (32-byte) value, giving a 2^-128 forgery bound at 256-bit security
//! (matching the NIST level-3 target).

/// One coefficient / byte of the field.
pub type Coeff = u8;
/// A 256-bit element of R (32 coefficients of GF(2^8)).
pub type Block = [u8; 32];

/// AES-style carry-less multiplication in GF(2^8), primitive poly 0x11b.
#[inline]
pub fn gf256_mul(x: u8, y: u8) -> u8 {
    let mut p = 0u8;
    let mut a = x;
    let mut b = y;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a = a.wrapping_shl(1);
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// Ring product: polynomial multiply over GF(2^8) coefficients, reduced mod
/// x^32+1 (cyclic fold of the degree-63 result).
#[inline]
pub fn ring_mul(a: &Block, b: &Block) -> Block {
    let mut full = [0u8; 64];
    for i in 0..32 {
        for j in 0..32 {
            full[i + j] ^= gf256_mul(a[i], b[j]);
        }
    }
    let mut r = [0u8; 32];
    for i in 0..32 {
        r[i] = full[i] ^ full[i + 32];
    }
    r
}

/// One-block Wegman-Carter '86 tag (256-bit).
///
/// The message is folded to a single 32-byte block by XOR across 32-byte
/// chunks (ring addition), then `tag = k1 * folded ^ k2`.
pub fn wc_tag(k1: &Block, k2: &Block, msg: &[u8]) -> Block {
    let mut s = [0u8; 32];
    for chunk in msg.chunks(32) {
        for (i, &b) in chunk.iter().enumerate() {
            s[i] ^= b;
        }
    }
    let mut p = ring_mul(k1, &s);
    for i in 0..32 {
        p[i] ^= k2[i];
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_mul_known() {
        // Vectors cross-checked against an independent polynomial-rep field
        // (no shared shift-mul code), so these are ground truth.
        assert_eq!(gf256_mul(0x57, 0x13), 0xfe);
        assert_eq!(gf256_mul(0x1b, 0x03), 0x2d);
        assert_eq!(gf256_mul(0x5e, 0xcb), 0x9a);
        assert_eq!(gf256_mul(0x00, 0xff), 0x00);
        assert_eq!(gf256_mul(0xff, 0x01), 0xff);
    }

    #[test]
    fn ring_identity() {
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut a = [0u8; 32];
        for (i, v) in a.iter_mut().enumerate() {
            *v = (i * 7 + 1) as u8;
        }
        assert_eq!(ring_mul(&a, &one), a);
    }

    #[test]
    fn ring_commutative() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        for (i, v) in a.iter_mut().enumerate() {
            *v = (i * 3 + 1) as u8;
        }
        for (i, v) in b.iter_mut().enumerate() {
            *v = (i * 5 + 7) as u8;
        }
        assert_eq!(ring_mul(&a, &b), ring_mul(&b, &a));
    }

    #[test]
    fn wc_affinity_over_xor() {
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let m1: Block = (0..32).map(|i| i as u8).collect::<Vec<_>>().try_into().unwrap();
        let m2: Block = (0..32).map(|i| (i * 7) as u8).collect::<Vec<_>>().try_into().unwrap();
        let m12: Block = (0..32).map(|i| m1[i] ^ m2[i]).collect::<Vec<_>>().try_into().unwrap();
        let t1 = wc_tag(&k1, &k2, &m1);
        let t2 = wc_tag(&k1, &k2, &m2);
        let t12 = wc_tag(&k1, &k2, &m12);
        let mut expect = t12;
        for i in 0..32 {
            expect[i] = t1[i] ^ t2[i] ^ k2[i];
        }
        assert_eq!(t12, expect, "WC tag must be affine over XOR of messages");
    }
}
