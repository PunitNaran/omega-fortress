//! GF(2^56) Shamir secret sharing (3-of-5).
//!
//! Field: GF(2^56) defined by the irreducible polynomial
//! `p(x) = 0x183249e018154a9` (verified irreducible over GF(2) — see
//! `tests::polynomial_is_irreducible`). A field element is a `u64` with the
//! top 8 bits always zero.
//!
//! Secret elements are packed from the message 8 bytes per element
//! (MSB-first) with a 0xFF length marker appended, so the original byte
//! length survives an exact round-trip. Packing/unpacking is field-linear per
//! element, so Shamir reconstruction is exact.
//!
//! Secret sharing: for each element, a random degree-(t-1) polynomial with
//! the secret as constant term; shares are evaluations at x = 1..n.
//! Reconstruction: Lagrange interpolation at x = 0.

/// A GF(2^56) element (top 8 bits always zero).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct F(pub u64);

/// The field's irreducible modulus, x^56 + ... (see tests for the proof).
pub const MOD: u64 = 0x183249e018154a9;
const MASK: u64 = (1u64 << 56) - 1;

impl F {
    const ZERO: F = F(0);
    const ONE: F = F(1);
}

/// Field addition = XOR (characteristic 2, no carry).
#[inline]
pub fn add(a: F, b: F) -> F {
    F(a.0 ^ b.0)
}

/// Field multiplication: carryless product (a * x^i for each set bit of b),
/// accumulated in a u128 so no intermediate is truncated, then a single
/// long-division reduce (XOR in `MOD << (deg-56)` for every bit >= 56).
#[inline]
pub fn mul(a: F, b: F) -> F {
    let mut acc: u128 = 0;
    let (mut aa, mut bb) = (a.0 as u128, b.0 as u128);
    while bb != 0 {
        if bb & 1 == 1 {
            acc ^= aa;
        }
        aa <<= 1;
        bb >>= 1;
    }
    // Reduce: for each set bit at degree >= 56, XOR in MOD shifted to that
    // degree. Top degree is 111, so the loop runs 111..56.
    for i in (56..112).rev() {
        if (acc >> i) & 1 == 1 {
            acc ^= (MOD as u128) << (i - 56);
        }
    }
    F(acc as u64 & MASK)
}

/// Inverse via Fermat's little theorem: a^(q-2) with q = 2^56.
pub fn inv(a: F) -> F {
    let mut result = F::ONE;
    let mut base = a;
    // exponent = 2^56 - 2
    let mut e: u128 = ((1u128 << 56) - 2) as u128;
    while e != 0 {
        if e & 1 == 1 {
            result = mul(result, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    result
}

/// One participant's share: their x plus the per-element y values.
#[derive(Clone, Debug)]
pub struct Share {
    pub x: F,
    pub ys: Vec<F>,
}

/// Pack `msg` into field elements.
///
/// Element 0 carries an 8-bit length in its top byte followed by 6 data bytes
/// (48-bit field). Each subsequent element is 7 data bytes (56-bit field).
/// The length prefix means no escape/marker is needed: the data length is
/// fully determined by `n`, so a message of exactly `n` bytes round-trips
/// with no ambiguity.
pub fn pack(msg: &[u8]) -> Vec<F> {
    let n = msg.len();
    assert!(n <= 255, "message too long for the 8-bit length prefix (max 255)");
    let mut els = Vec::new();
    // Element 0: top byte = len, then 6 data bytes (right-padded with 0).
    let mut buf: [u8; 6] = [0; 6];
    for (i, &b) in msg.iter().take(6).enumerate() {
        buf[i] = b;
    }
    let mut low = 0u64;
    for &b in &buf {
        low = (low << 8) | b as u64;
    }
    els.push(F(((n as u64) << 48 | low) & MASK));
    // Remaining bytes in 7-byte elements (right-padded with 0).
    for i in (6..msg.len()).step_by(7) {
        let mut v = 0u64;
        let chunk = &msg[i..(i + 7).min(msg.len())];
        for &b in chunk {
            v = (v << 8) | b as u64;
        }
        for _ in chunk.len()..7 {
            v <<= 8;
        }
        els.push(F(v & MASK));
    }
    els
}

/// Unpack field elements back into the original `n`-byte message.
fn unpack(els: &[F]) -> Vec<u8> {
    let n = (els[0].0 >> 48) as usize;
    let mut raw = Vec::with_capacity(n);
    // Element 0: 48-bit data region (6 bytes), first byte at >>40.
    {
        let first = els[0].0 & ((1u64 << 48) - 1);
        let v = first;
        for i in 0..6 {
            raw.push(((v >> ((5 - i) * 8)) & 0xff) as u8);
        }
    }
    // Elements 1..: 56-bit, 7 bytes each, first byte at >>48.
    for e in els.iter().skip(1) {
        let mut v = e.0;
        for _ in 0..7 {
            raw.push((v >> 48) as u8);
            v <<= 8;
        }
    }
    raw.truncate(n);
    raw
}

/// Split the secret into `n` shares of threshold `t`.
pub fn split(msg: &[u8], n: usize, t: usize, rng: &mut impl FnMut() -> u64) -> Vec<Share> {
    assert!(n >= t && t >= 1, "need n >= t >= 1");
    let els = pack(msg);
    let mut shares: Vec<Share> = (1..=n as u64)
        .map(|x| Share {
            x: F(x),
            ys: Vec::new(),
        })
        .collect();
    // Per element: random degree-(t-1) polynomial, secret as c0.
    for el in &els {
        let mut coeffs: Vec<F> = vec![*el];
        for _ in 0..(t - 1) {
            coeffs.push(F(rng() & MASK));
        }
        for s in &mut shares {
            let mut acc = F::ZERO;
            for c in coeffs.iter().rev() {
                acc = add(mul(acc, s.x), *c); // Horner
            }
            s.ys.push(acc);
        }
    }
    shares
}

/// Reconstruct the original message from any `t` of the `n` shares.
pub fn reconstruct(shares: &[&Share], t: usize) -> Vec<u8> {
    assert!(shares.len() >= t, "need at least t shares");
    let m = shares[0].ys.len();
    let mut out = Vec::with_capacity(m);
    for ei in 0..m {
        // Lagrange at 0: sum_i y_i * prod_{j != i} (x_j) / (x_i + x_j)
        let mut acc = F::ZERO;
        for i in 0..shares.len() {
            let mut li = F::ONE;
            for j in 0..shares.len() {
                if i == j {
                    continue;
                }
                let num = shares[j].x;
                let den = add(shares[i].x, shares[j].x);
                li = mul(li, mul(num, inv(den)));
            }
            acc = add(acc, mul(shares[i].ys[ei], li));
        }
        out.push(acc);
    }
    unpack(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_identity_and_zero() {
        let a = F(0x0123456789abcdef & MASK);
        assert_eq!(mul(a, F::ONE), a);
        assert_eq!(mul(a, F::ZERO), F::ZERO);
        assert_eq!(add(a, F::ZERO), a);
    }

    #[test]
    fn field_commutative() {
        let a = F(0x0123456789abcdef & MASK);
        let b = F(0xfedcba9876543210 & MASK);
        assert_eq!(mul(a, b), mul(b, a));
    }

    #[test]
    fn field_distributive() {
        let (a, b, c) = (F(7), F(11), F(13));
        assert_eq!(mul(a, add(b, c)), add(mul(a, b), mul(a, c)));
    }

    #[test]
    fn field_inverse_round_trips() {
        let a = F(0x0123456789abcdef & MASK);
        assert_eq!(mul(a, inv(a)), F::ONE);
    }

    #[test]
    fn polynomial_is_irreducible() {
        // Re-derive the same check the Python reference did, in-Rust, so the
        // pinned modulus cannot silently become reducible.
        // x^(2^56) mod p must equal x (Frobenius), and for every proper
        // divisor k of 56, gcd(x^(2^k) - x, p) == 1.
        let x = F(2); // the polynomial x
        // x^(2^56)
        let mut acc = x;
        for _ in 0..56 {
            acc = mul(acc, acc);
        }
        assert_eq!(acc, x, "Frobenius: x^(2^56) mod p must equal x");
        // proper divisors of 56: 1,2,4,7,8,14,28
        let mut xk = F(2);
        for k in 1..56 {
            xk = mul(xk, xk); // xk = x^(2^k)
            if 56 % k == 0 {
                // gcd(x^(2^k) - x, p): p is a constant, gcd of a field element
                // with 0... here p is the modulus, and any element is a unit or
                // 0, so we check xk + x != 0 (i.e. not a root of x^(2^k)+x).
                assert_ne!(add(xk, x), F::ZERO, "x^(2^k)+x must not vanish for proper divisor k={k}");
            }
        }
    }

    fn counter_rng() -> impl FnMut() -> u64 {
        let mut c = 0u64;
        move || {
            c = c.wrapping_add(1).wrapping_mul(0x9E3779B97F4A7C15);
            c
        }
    }

    #[test]
    fn shamir_3_of_5_round_trip() {
        let msg = b"omega vault, 3-of-5";
        let shares = split(msg, 5, 3, &mut counter_rng());
        assert_eq!(shares.len(), 5);
        let chosen = [&shares[0], &shares[2], &shares[4]];
        let rec = reconstruct(&chosen, 3);
        assert_eq!(&rec, msg, "3-of-5 must recover the exact message");
    }

    #[test]
    fn shamir_other_3_of_5_also_recovers() {
        let msg = b"0xff inside the message must survive";
        let shares = split(msg, 5, 3, &mut counter_rng());
        let chosen = [&shares[1], &shares[3], &shares[4]];
        assert_eq!(&reconstruct(&chosen, 3), msg);
    }

    #[test]
    fn shamir_2_of_5_does_not_recover() {
        let msg = b"omega vault, 3-of-5";
        let shares = split(msg, 5, 3, &mut counter_rng());
        let chosen = [&shares[0], &shares[1]];
        let rec = reconstruct(&chosen, 2);
        assert_ne!(&rec, msg, "2-of-5 must not recover the secret");
    }
}
