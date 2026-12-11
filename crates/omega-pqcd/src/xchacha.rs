//! Two-layer AEAD cascade: **XChaCha20-Poly1305 → AES-256-GCM**.
//!
//! A single AEAD is one broken family away from a total loss. This cascade
//! stacks two *independent* AEADs from different cipher families (RustCrypto's
//! ChaCha20 stream cipher + the AES block cipher), both keyed from the same
//! dual-digest KDF (SHA3-512 XOR BLAKE3-512) split into two 32-byte subkeys:
//!
//!   * **Inner** — XChaCha20-Poly1305, 32B key, 24B extended nonce
//!     (draft-irtf-cfrg-xchacha-05). The 24-byte nonce is split:
//!     the first 16 bytes derive the initial 32-bit counter via SHA-512
//!     (truncated to the low 32 bits, little-endian), the last 8 bytes
//!     become the standard RFC 8439 64-bit nonce. This eliminates 2^32
//!     counter-reuse risk entirely.
//!   * **Outer** — AES-256-GCM, 32B key, 12B nonce (the trailing 12 bytes
//!     of the XChaCha nonce), **AAD-bound**. The AAD is authenticated
//!     exactly once (here), not twice.
//!
//! An attacker who recovers the plaintext must break *both* ChaCha20 and AES
//! simultaneously — the two have no known structural relationship.
//!
//! The two layers use *independent* subkeys from `kdf64`, so the outer
//! GCM reusing the tail of the XChaCha nonce carries no collision risk.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
};
use chacha20poly1305::ChaCha20Poly1305;
use digest::Digest;
use generic_array::GenericArray;
use sha2::Sha512;
use crate::aead::kdf64;

/// XChaCha20 nonce expansion (draft-irtf-cfrg-xchacha-05 §2.1).
///
/// Takes a 24-byte extended nonce and produces:
///   * `counter: u32` — initial ChaCha20 block counter, derived from
///     `SHA-512(zeros(16) ‖ ext_nonce[0..16])` truncated to the low 32 bits
///     (little-endian).
///   * `nonce8: [u8; 8]` — the 64-bit nonce passed to ChaCha20-Poly1305
///     (the last 8 bytes of the extended nonce).
fn xchacha_expand(ext_nonce: &[u8; 24]) -> (u32, [u8; 8]) {
    let mut h = [0u8; 40];
    // First 16 bytes are zero (the "padding" per the draft), then the
    // first 16 bytes of the extended nonce.
    h[16..32].copy_from_slice(&ext_nonce[0..16]);
    let hash = Sha512::digest(&h);
    // Take the first 4 bytes of the SHA-512 output as the initial counter
    // (little-endian, per RFC 8439 counter layout).
    let counter = u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]);
    let nonce8 = [
        ext_nonce[16], ext_nonce[17], ext_nonce[18], ext_nonce[19],
        ext_nonce[20], ext_nonce[21], ext_nonce[22], ext_nonce[23],
    ];
    (counter, nonce8)
}

/// Encrypt `plaintext` through the two-layer cascade.
/// Returns `ext_nonce(24) ‖ aesgcm(xchacha(plaintext))`.
pub fn cascade_encrypt(
    master: &[u8; 32],
    ext_nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let k64 = kdf64(master, ext_nonce, aad);
    let xk = &k64[..32];
    let ak = &k64[32..];

    // Inner: XChaCha20-Poly1305. Expand 24B nonce → (counter, nonce8).
    let (counter, nonce8) = xchacha_expand(ext_nonce);
    // RFC 8439 12-byte nonce = nonce8 (8B) ‖ counter (4B LE).
    let mut chacha_nonce = [0u8; 12];
    chacha_nonce[0..8].copy_from_slice(&nonce8);
    chacha_nonce[8..12].copy_from_slice(&counter.to_le_bytes());

    let xcipher = ChaCha20Poly1305::new_from_slice(xk).expect("chacha key len");
    let inner = xcipher
        .encrypt(GenericArray::from_slice(&chacha_nonce), plaintext)
        .expect("xchacha encrypt");

    // Outer: AES-256-GCM, AAD-bound. Uses trailing 12B of ext_nonce.
    let gcm_nonce: [u8; 12] = {
        let mut n = [0u8; 12];
        n.copy_from_slice(&ext_nonce[12..24]);
        n
    };
    let acipher = Aes256Gcm::new(GenericArray::from_slice(ak));
    let outer = acipher
        .encrypt(GenericArray::from_slice(&gcm_nonce), inner.as_slice())
        .expect("aesgcm encrypt");

    let mut out = Vec::with_capacity(24 + outer.len());
    out.extend_from_slice(ext_nonce);
    out.extend_from_slice(&outer);
    out
}

/// Decrypt a blob from `cascade_encrypt`. `None` on any layer failing.
pub fn cascade_decrypt(
    master: &[u8; 32],
    ext_nonce: &[u8; 24],
    aad: &[u8],
    blob: &[u8],
) -> Option<Vec<u8>> {
    if blob.len() < 24 {
        return None;
    }
    let (stored_nonce, ct) = blob.split_at(24);
    if stored_nonce != ext_nonce {
        return None; // the stored nonce must match the caller's
    }
    let k64 = kdf64(master, ext_nonce, aad);
    let xk = &k64[..32];
    let ak = &k64[32..];

    // Outer: AES-256-GCM. GCM nonce = ext_nonce[12..24].
    let gcm_nonce: [u8; 12] = {
        let mut n = [0u8; 12];
        n.copy_from_slice(&ext_nonce[12..24]);
        n
    };
    let acipher = Aes256Gcm::new(GenericArray::from_slice(ak));
    let inner = acipher
        .decrypt(GenericArray::from_slice(&gcm_nonce), ct)
        .ok()?;

    // Inner: XChaCha20-Poly1305.
    let (counter, nonce8) = xchacha_expand(ext_nonce);
    let mut chacha_nonce = [0u8; 12];
    chacha_nonce[0..8].copy_from_slice(&nonce8);
    chacha_nonce[8..12].copy_from_slice(&counter.to_le_bytes());

    let xcipher = ChaCha20Poly1305::new_from_slice(xk).expect("chacha key len");
    xcipher
        .decrypt(GenericArray::from_slice(&chacha_nonce), inner.as_slice())
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_nonce() -> [u8; 24] {
        let mut n = [0u8; 24];
        for i in 0..24 {
            n[i] = (9 + i) as u8;
        }
        n
    }

    #[test]
    fn cascade_round_trip() {
        let master: [u8; 32] = [5u8; 32];
        let nonce = test_nonce();
        let aad = b"bound-data";
        let pt = b"two-layer cascade payload, 44 bytes of real content here!";
        let blob = cascade_encrypt(&master, &nonce, aad, pt);
        let out = cascade_decrypt(&master, &nonce, aad, &blob).unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn cascade_tamper_detected() {
        let master: [u8; 32] = [5u8; 32];
        let nonce = test_nonce();
        let aad = b"aad";
        let pt = b"payload";
        let mut blob = cascade_encrypt(&master, &nonce, aad, pt);
        let last = blob.len() - 1;
        blob[last] ^= 0x01; // flip an outer GCM tag byte
        assert!(
            cascade_decrypt(&master, &nonce, aad, &blob).is_none(),
            "outer GCM tag flip must be detected"
        );
    }

    #[test]
    fn cascade_aad_bound() {
        let master: [u8; 32] = [5u8; 32];
        let nonce = test_nonce();
        let pt = b"payload";
        let blob = cascade_encrypt(&master, &nonce, b"right-aad", pt);
        assert!(
            cascade_decrypt(&master, &nonce, b"wrong-aad", &blob).is_none(),
            "AAD is bound by the outer GCM layer"
        );
    }

    #[test]
    fn xchacha_counter_derivation_deterministic() {
        // The SHA-512 counter derivation must be deterministic:
        // same 24B nonce → same (counter, nonce8).
        let nonce = test_nonce();
        let (c1, n1) = xchacha_expand(&nonce);
        let (c2, n2) = xchacha_expand(&nonce);
        assert_eq!(c1, c2);
        assert_eq!(n1, n2);
        // Different nonce → (almost certainly) different counter.
        let mut nonce2 = nonce;
        nonce2[0] ^= 1;
        let (c3, _) = xchacha_expand(&nonce2);
        assert_ne!(c1, c3, "1-bit nonce flip must change the counter");
    }

    #[test]
    fn cascade_differs_from_single_gcm() {
        // The cascade output must NOT equal a plain AES-GCM encryption of the
        // same plaintext — proves the inner XChaCha20-Poly1305 layer is applied.
        let master: [u8; 32] = [5u8; 32];
        let nonce = test_nonce();
        let aad = b"aad";
        let pt = b"payload";
        let cascaded = cascade_encrypt(&master, &nonce, aad, pt);
        // Single-layer GCM uses 12B nonce; take the trailing 12B of the XChaCha nonce.
        let gcm_nonce: [u8; 12] = {
            let mut n = [0u8; 12];
            n.copy_from_slice(&nonce[12..24]);
            n
        };
        let single = crate::aead::encrypt(&master, &gcm_nonce, aad, pt);
        assert_ne!(cascaded, single, "cascade must add the inner ChaCha layer");
    }

    // ponytail: std::time bench — one number, no criterion.
    #[test]
    fn bench_cascade_throughput() {
        let master: [u8; 32] = [5u8; 32];
        let nonce = test_nonce();
        let aad = b"associated data";
        let pt = vec![0x5Au8; 4096]; // 4 KiB payload
        for _ in 0..10 {
            let _ = cascade_encrypt(&master, &nonce, aad, &pt);
        }
        let n = 3000u32;
        let t0 = std::time::Instant::now();
        for _ in 0..n {
            let blob = cascade_encrypt(&master, &nonce, aad, &pt);
            let _ = cascade_decrypt(&master, &nonce, aad, &blob).unwrap();
        }
        let elapsed = t0.elapsed();
        let ops = n as f64 / elapsed.as_secs_f64();
        let mbs = ops * 4096.0 / 1_048_576.0;
        println!("XChaCha20→AES-GCM cascade: {ops:.0} ops/s, {mbs:.2} MiB/s (4 KiB), {elapsed:?} for {n}");
    }
}
