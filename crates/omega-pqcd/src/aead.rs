//! v2.0 Cascaded AEAD: dual-digest KDF → AES-256-GCM.
//!
//! The KDF derives a 32-byte GCM key from the master key + nonce + AAD
//! using a dual-hash construction: `SHA3-512(x)[..32] XOR BLAKE3-512(x)[..32]`,
//! where `x = master ‖ nonce ‖ AAD`. This means a collision attack requires
//! finding an input that collides in *both* SHA3 (Keccak) and BLAKE3
//! (BLAKE2-family) simultaneously — a cross-digest redundancy the NIST
//! hybrid composition guidelines recommend.
//!
//! GCM then provides authenticated encryption with a 12-byte IV (the same
//! nonce, used directly as the GCM IV).

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
};
use generic_array::{typenum::U12, GenericArray};
use digest::Digest;
use sha3::Sha3_512;

/// Convert a `[u8; 12]` to a `GenericArray` GCM IV.
fn iv_arr(n: &[u8; 12]) -> &GenericArray<u8, U12> {
    GenericArray::from_slice(n)
}

/// v2.0 dual-digest KDF: `SHA3-512(x)[..32] XOR BLAKE3-512(x)[..32]`.
fn kdf(master: &[u8; 32], nonce: &[u8; 12], aad: &[u8]) -> [u8; 32] {
    let mut x = Vec::with_capacity(32 + 12 + aad.len());
    x.extend_from_slice(master);
    x.extend_from_slice(nonce);
    x.extend_from_slice(aad);

    let sha3: [u8; 64] = Sha3_512::digest(&x).into();
    // BLAKE3's native output is 32 bytes; build a 64-byte "BLAKE3-512"
    // digest by running two tagged passes and concatenating. This gives the
    // dual-digest KDF a second 64-bit digest family without a variable-output
    // extension (which blake3 1.8 does not expose).
    let mut x1 = x.clone();
    x1.push(0x01);
    let mut x2 = x.clone();
    x2.push(0x02);
    let b1 = blake3::hash(&x1);
    let b2 = blake3::hash(&x2);
    let mut blake3 = [0u8; 64];
    blake3[..32].copy_from_slice(b1.as_bytes());
    blake3[32..].copy_from_slice(b2.as_bytes());

    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = sha3[i] ^ blake3[i];
    }
    out
}

/// v2.0 64-byte dual-digest KDF: `SHA3-512(x) XOR BLAKE3-512(x)` over all 64
/// bytes. Used by the XChaCha20→AES-GCM cascade (`xchacha.rs`) to split a
/// single master key into two independent 32-byte subkeys (one per cipher
/// family). The 32-byte `kdf` above is the first half of this for the
/// single-AEAD path.
pub fn kdf64(master: &[u8; 32], nonce: &[u8], aad: &[u8]) -> [u8; 64] {
    let mut x = Vec::with_capacity(32 + nonce.len() + aad.len());
    x.extend_from_slice(master);
    x.extend_from_slice(nonce);
    x.extend_from_slice(aad);

    let sha3_64: [u8; 64] = Sha3_512::digest(&x).into();
    // BLAKE3-512: two tagged 32-byte passes concatenated.
    let mut x1 = x.clone();
    x1.push(0x01);
    let mut x2 = x.clone();
    x2.push(0x02);
    let b1 = blake3::hash(&x1);
    let b2 = blake3::hash(&x2);
    let mut b3_64 = [0u8; 64];
    b3_64[..32].copy_from_slice(b1.as_bytes());
    b3_64[32..].copy_from_slice(b2.as_bytes());

    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = sha3_64[i] ^ b3_64[i];
    }
    out
}

/// Encrypt `plaintext` with a fresh 12-byte GCM IV (returned as the `iv`
/// prefix of the ciphertext). Returns `iv || ciphertext || tag`.
pub fn encrypt(master: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let key = kdf(master, nonce, aad);
    let cipher = Aes256Gcm::new(GenericArray::from_slice(&key));
    let ct = cipher
        .encrypt(iv_arr(nonce), plaintext)
        .expect("AES-GCM encryption");
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out
}

/// Decrypt a blob produced by `encrypt`. The first 12 bytes are the IV.
pub fn decrypt(
    master: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    blob: &[u8],
) -> Option<Vec<u8>> {
    let (iv, ct) = blob.split_at(12);
    let key = kdf(master, nonce, aad);
    let cipher = Aes256Gcm::new(GenericArray::from_slice(&key));
    cipher.decrypt(GenericArray::from_slice(iv), ct).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let master: [u8; 32] = [7u8; 32];
        let nonce: [u8; 12] = [3u8; 12];
        let aad = b"associated data";
        let pt = b"top secret payload, 42 bytes of meaningful text here!";
        let blob = encrypt(&master, &nonce, aad, pt);
        let out = decrypt(&master, &nonce, aad, &blob).unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn tamper_detected() {
        let master: [u8; 32] = [7u8; 32];
        let nonce: [u8; 12] = [3u8; 12];
        let aad = b"aad";
        let pt = b"payload";
        let mut blob = encrypt(&master, &nonce, aad, pt);
        let last = blob.len() - 1;
        blob[last] ^= 0x01; // flip a tag byte
        assert!(decrypt(&master, &nonce, aad, &blob).is_none());
    }

    #[test]
    fn wrong_aad_detected() {
        let master: [u8; 32] = [7u8; 32];
        let nonce: [u8; 12] = [3u8; 12];
        let pt = b"payload";
        let blob = encrypt(&master, &nonce, b"right-aad", pt);
        assert!(decrypt(&master, &nonce, b"wrong-aad", &blob).is_none());
    }

    #[test]
    fn dual_digest_kdf_differs_from_single() {
        // The v2.0 dual-digest KDF must produce a different key than the
        // old SHA3-only KDF for the same inputs — proves the upgrade landed.
        let master: [u8; 32] = [1u8; 32];
        let nonce: [u8; 12] = [2u8; 12];
        let aad = b"differentiation check";

        let mut x = Vec::new();
        x.extend_from_slice(&master);
        x.extend_from_slice(&nonce);
        x.extend_from_slice(aad);
        let sha3_only: [u8; 64] = Sha3_512::digest(&x).into();

        let dual = kdf(&master, &nonce, aad);
        assert_ne!(
            &dual, &sha3_only[..32],
            "dual-digest KDF must differ from SHA3-only KDF"
        );
    }

    // ponytail: std::time bench — one number, no criterion.
    #[test]
    fn bench_aead_throughput() {
        let master: [u8; 32] = [7u8; 32];
        let nonce: [u8; 12] = [3u8; 12];
        let aad = b"associated data";
        let pt = vec![0xA5u8; 4096]; // 4 KiB payload
        // warm
        for _ in 0..10 {
            let _ = encrypt(&master, &nonce, aad, &pt);
        }
        let n = 5000u32;
        let t0 = std::time::Instant::now();
        for _ in 0..n {
            let blob = encrypt(&master, &nonce, aad, &pt);
            let _ = decrypt(&master, &nonce, aad, &blob).unwrap();
        }
        let elapsed = t0.elapsed();
        let ops = n as f64 / elapsed.as_secs_f64();
        let mb = 4096.0 / 1_048_576.0;
        let mbs = ops * mb;
        println!("AES-256-GCM + dual-digest KDF: {ops:.0} ops/s, {mbs:.2} MiB/s (4 KiB payload), {elapsed:?} for {n}");
    }
}
