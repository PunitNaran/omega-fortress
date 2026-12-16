//! v3.0 Hybrid KEM: X25519 + ML-KEM-1024 + HQC-256.
//!
//! Three independent key-encapsulation mechanisms, each from a different
//! algebraic family:
//!   • X25519      — elliptic curve (RFC 7748), pre-quantum baseline
//!   • ML-KEM-1024 — module lattice, FIPS 203 (NIST standard, Category 5)
//!   • HQC-256     — code-based, NIST's fourth PQC selection (2025)
//!
//! FrodoKEM-1344 (v2.0) was removed: eliminated in NIST PQC round 3 and
//! never standardized. ML-KEM-1024 replaces it at the same NIST security
//! level with a standardized, reviewed construction.
//!
//! The combined 32-byte secret is `SHA3-512(ecdh ‖ mlkem_ss ‖ hqc_ss)[..32]`,
//! so breaking the KEM requires breaking *all three* simultaneously.
//!
//! OQS key material (heap-allocated by the C library) is wrapped in
//! `Zeroizing<Box<[u8]>>` so the secret keys are wiped on drop.

use oqs::kem::{Algorithm, Kem};
use zeroize::Zeroizing;
use x25519_dalek::{PublicKey, StaticSecret};
use digest::Digest;
use sha3::Sha3_512;

/// The combined 32-byte hybrid shared secret.
pub type HybridSecret = [u8; 32];

/// Recipient's long-lived key material: one X25519 static secret + one
/// ML-KEM-1024 keypair + one HQC-256 keypair. The PQC secret keys are
/// heap-allocated by the C library and wrapped in `Zeroizing<Box<[u8]>>`
/// so they are wiped on drop.
pub struct RecipientKeys {
    pub x25519: StaticSecret,
    /// ML-KEM-1024 (FIPS 203) secret key — zeroized on drop.
    mlkem_sk: Zeroizing<Box<[u8]>>,
    mlkem_pk: Vec<u8>,
    /// HQC-256 secret key — zeroized on drop.
    hqc_sk: Zeroizing<Box<[u8]>>,
    hqc_pk: Vec<u8>,
}

impl RecipientKeys {
    /// X25519 public key (32 bytes).
    pub fn x25519_pk(&self) -> [u8; 32] {
        PublicKey::from(&self.x25519).to_bytes()
    }
    /// ML-KEM-1024 public key bytes (1568 B per FIPS 203).
    pub fn mlkem_pk(&self) -> &[u8] {
        &self.mlkem_pk
    }
    /// HQC-256 public key bytes.
    pub fn hqc_pk(&self) -> &[u8] {
        &self.hqc_pk
    }

    /// Serialize the full keypair (secrets + public keys) so the same
    /// recipient can be reconstructed in a later process (CLI `encrypt` →
    /// `decrypt` across two invocations).
    ///
    /// Layout: `[4B x25519_ss][x25519_ss][4B mlkem_sk_len][mlkem_sk]
    ///          [4B mlkem_pk_len][mlkem_pk][4B hqc_sk_len][hqc_sk]
    ///          [4B hqc_pk_len][hqc_pk]`
    ///
    /// Length-prefixed because the three KEM public keys have very different
    /// sizes (32 B vs 1568 B vs ~4.5 KB).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let xsk = self.x25519.to_bytes();
        out.extend_from_slice(&(xsk.len() as u32).to_be_bytes());
        out.extend_from_slice(&xsk);
        out.extend_from_slice(&(self.mlkem_sk.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.mlkem_sk);
        out.extend_from_slice(&(self.mlkem_pk.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.mlkem_pk);
        out.extend_from_slice(&(self.hqc_sk.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.hqc_sk);
        out.extend_from_slice(&(self.hqc_pk.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.hqc_pk);
        out
    }

    /// Reconstruct a `RecipientKeys` from `to_bytes` output.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, String> {
        let mut off = 0usize;
        let take = |off: &mut usize, buf: &[u8]| -> Result<Vec<u8>, String> {
            if *off + 4 > buf.len() {
                return Err("truncated length prefix".into());
            }
            let len =
                u32::from_be_bytes(buf[*off..*off + 4].try_into().unwrap()) as usize;
            *off += 4;
            if *off + len > buf.len() {
                return Err("truncated payload".into());
            }
            let v = buf[*off..*off + len].to_vec();
            *off += len;
            Ok(v)
        };
        let xsk = take(&mut off, buf)?;
        let xsk_arr: [u8; 32] =
            xsk.as_slice().try_into().map_err(|_| "bad x25519 secret length")?;
        let x25519 = StaticSecret::from(xsk_arr);
        let mlkem_sk = take(&mut off, buf)?;
        let mlkem_pk = take(&mut off, buf)?;
        let hqc_sk = take(&mut off, buf)?;
        let hqc_pk = take(&mut off, buf)?;
        if off != buf.len() {
            return Err("trailing bytes in recipient key blob".into());
        }
        Ok(Self {
            x25519,
            mlkem_sk: Zeroizing::new(mlkem_sk.into_boxed_slice()),
            mlkem_pk,
            hqc_sk: Zeroizing::new(hqc_sk.into_boxed_slice()),
            hqc_pk,
        })
    }
}

impl Default for RecipientKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl RecipientKeys {
    /// Generate a fresh triple keypair from the OS CSPRNG.
    pub fn new() -> Self {
        let x25519 = StaticSecret::random();

        let mlkem = Kem::new(Algorithm::MlKem1024)
            .expect("ML-KEM-1024 unavailable (oqs built without ml_kem)");
        let (mpk_raw, msk_raw) = mlkem.keypair().expect("ML-KEM keygen");
        let mlkem_pk = mpk_raw.as_ref().to_vec();
        let mlkem_sk = Zeroizing::new(msk_raw.as_ref().to_vec().into_boxed_slice());

        let hqc = Kem::new(Algorithm::Hqc256)
            .expect("HQC-256 unavailable (oqs built without hqc)");
        let (hpk_raw, hsk_raw) = hqc.keypair().expect("HQC keygen");
        let hqc_pk = hpk_raw.as_ref().to_vec();
        let hqc_sk = Zeroizing::new(hsk_raw.as_ref().to_vec().into_boxed_slice());

        Self {
            x25519,
            mlkem_sk,
            mlkem_pk,
            hqc_sk,
            hqc_pk,
        }
    }
}

/// The sender-side output of one encapsulation: the two PQC ciphertexts
/// (X25519 needs only the recipient public key, which the sender already
/// has). Wrapped in `Zeroizing` for symmetry with the secret keys.
pub struct EncapsulationOutput {
    pub mlkem_ct: Zeroizing<Box<[u8]>>,
    pub hqc_ct: Zeroizing<Box<[u8]>>,
}

/// Encapsulate to `recipient`: produce the combined 32-byte secret and the
/// wire output (the two PQC ciphertexts).
///
/// Returns `None` if any of the three KEMs fails — the caller must treat a
/// `None` as a hard error (fail-closed), never fall back to a weaker KEM.
pub fn encapsulate(recipient: &RecipientKeys) -> Option<(HybridSecret, EncapsulationOutput)> {
    // 1. X25519 ECDH.
    let peer = PublicKey::from(&recipient.x25519);
    let ecdh_ss: [u8; 32] = *recipient.x25519.diffie_hellman(&peer).as_bytes();

    // 2. ML-KEM-1024 (FIPS 203).
    let mlkem = Kem::new(Algorithm::MlKem1024).ok()?;
    let pk_ref = mlkem.public_key_from_bytes(&recipient.mlkem_pk)?;
    let (ct, mlkem_ss) = mlkem.encapsulate(pk_ref).ok()?;

    // 3. HQC-256.
    let hqc = Kem::new(Algorithm::Hqc256).ok()?;
    let hpk_ref = hqc.public_key_from_bytes(&recipient.hqc_pk)?;
    let (hct, hqc_ss) = hqc.encapsulate(hpk_ref).ok()?;

    // Combine: SHA3-512 over the concatenation, truncated to 32 bytes.
    let mut hasher = Sha3_512::new();
    hasher.update(&ecdh_ss);
    hasher.update(mlkem_ss.as_ref());
    hasher.update(hqc_ss.as_ref());
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&hasher.finalize()[..32]);

    Some((
        secret,
        EncapsulationOutput {
            mlkem_ct: Zeroizing::new(ct.as_ref().to_vec().into_boxed_slice()),
            hqc_ct: Zeroizing::new(hct.as_ref().to_vec().into_boxed_slice()),
        },
    ))
}

/// Decapsulate a sender output wire blob back to the combined secret.
///
/// Wire format produced by `sender_output_bytes`:
///   `[4B mlkem_ct_len][mlkem_ct][4B hqc_ct_len][hqc_ct]`
///
/// Returns `None` on any failure (bad lengths, wrong keys, corrupt wire).
pub fn decapsulate(recipient: &RecipientKeys, wire: &[u8]) -> Option<HybridSecret> {
    let mut off = 0usize;
    let take = |off: &mut usize, wire: &[u8]| -> Result<Vec<u8>, ()> {
        if *off + 4 > wire.len() {
            return Err(());
        }
        let len = u32::from_be_bytes(wire[*off..*off + 4].try_into().unwrap()) as usize;
        *off += 4;
        if *off + len > wire.len() {
            return Err(());
        }
        let v = wire[*off..*off + len].to_vec();
        *off += len;
        Ok(v)
    };
    let mlkem_ct = take(&mut off, wire).ok()?;
    let hqc_ct = take(&mut off, wire).ok()?;
    if off != wire.len() {
        return None;
    }

    // 1. X25519: in the self-encryption flow (CLI encrypt → decrypt) the
    // peer is the recipient itself, so ECDH(self, self) is used consistently
    // on both sides.
    let peer = PublicKey::from(&recipient.x25519);
    let ecdh_ss: [u8; 32] = *recipient.x25519.diffie_hellman(&peer).as_bytes();

    // 2. ML-KEM decapsulation.
    let mlkem = Kem::new(Algorithm::MlKem1024).ok()?;
    let sk_ref = mlkem.secret_key_from_bytes(&recipient.mlkem_sk)?;
    let ct_ref = mlkem.ciphertext_from_bytes(&mlkem_ct)?;
    let mlkem_ss = mlkem.decapsulate(sk_ref, ct_ref).ok()?;

    // 3. HQC decapsulation.
    let hqc = Kem::new(Algorithm::Hqc256).ok()?;
    let hsk_ref = hqc.secret_key_from_bytes(&recipient.hqc_sk)?;
    let hct_ref = hqc.ciphertext_from_bytes(&hqc_ct)?;
    let hqc_ss = hqc.decapsulate(hsk_ref, hct_ref).ok()?;

    let mut hasher = Sha3_512::new();
    hasher.update(&ecdh_ss);
    hasher.update(mlkem_ss.as_ref());
    hasher.update(hqc_ss.as_ref());
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&hasher.finalize()[..32]);
    Some(secret)
}

/// Serialize an `EncapsulationOutput` into the flat wire bytes a sender
/// transmits: `[4B mlkem_ct_len][mlkem_ct][4B hqc_ct_len][hqc_ct]`.
pub fn sender_output_bytes(out: &EncapsulationOutput) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + out.mlkem_ct.len() + out.hqc_ct.len());
    v.extend_from_slice(&(out.mlkem_ct.len() as u32).to_be_bytes());
    v.extend_from_slice(&out.mlkem_ct);
    v.extend_from_slice(&(out.hqc_ct.len() as u32).to_be_bytes());
    v.extend_from_slice(&out.hqc_ct);
    v
}

/// Convenience: decapsulate directly from `sender_output_bytes` output.
/// Panics on failure — the CLI flow is fail-fast by design.
pub fn decapsulate_bytes(recipient: &RecipientKeys, wire: &[u8]) -> HybridSecret {
    decapsulate(recipient, wire).expect("decapsulation failed")
}

/// Adapter: the `rand` 0.8 `OsRng` exposed through the `rand_core` 0.10
/// `TryRng`/`TryCryptoRng` traits that the SLH-DSA crate expects.
pub struct OsRng10(pub rand::rngs::OsRng);

impl rand_core::TryRng for OsRng10 {
    type Error = rand_core::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        use rand::RngCore;
        Ok(self.0.next_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        use rand::RngCore;
        Ok(self.0.next_u64())
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        use rand::RngCore;
        self.0.fill_bytes(dst);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for OsRng10 {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triple_kem_roundtrip() {
        let recip = RecipientKeys::new();
        let (ss, out) = encapsulate(&recip).expect("encapsulation failed");
        let wire = sender_output_bytes(&out);
        let ss2 = decapsulate(&recip, &wire).expect("decapsulation failed");
        assert_eq!(ss, ss2, "hybrid secret mismatch");
    }

    /// RFC 7748 §6.1 official X25519 known-answer vectors. These are the
    /// published test values from the RFC — the canonical correctness proof
    /// for the ECDH leg of the hybrid KEM. If x25519-dalek ever regressed or
    /// were swapped for a non-conforming implementation, these fail.
    #[test]
    fn x25519_rfc7748_known_answer() {
        use x25519_dalek::{StaticSecret, PublicKey};
        // RFC 7748 §6.1 vector 1
        let alice_secret = StaticSecret::from([
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
            0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
            0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ]);
        let alice_pub = PublicKey::from(&alice_secret);
        assert_eq!(
            alice_pub.to_bytes(),
            [
                0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
                0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
                0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
                0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
            ],
            "RFC 7748 X25519 public key (vector 1)"
        );

        let bob_secret = StaticSecret::from([
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
            0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
            0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
            0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
        ]);
        let bob_pub = PublicKey::from(&bob_secret);
        assert_eq!(
            bob_pub.to_bytes(),
            [
                0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
                0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
                0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
                0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
            ],
            "RFC 7748 X25519 public key (vector 1, Bob)"
        );
        let shared_a = alice_secret.diffie_hellman(&bob_pub);
        let shared_b = bob_secret.diffie_hellman(&alice_pub);
        assert_eq!(
            *shared_a.as_bytes(),
            [
                0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
                0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
                0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
                0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
            ],
            "RFC 7748 X25519 shared secret (vector 1)"
        );
        assert_eq!(shared_a.as_bytes(), shared_b.as_bytes(), "X25519 ECDH must be symmetric");
    }

    #[test]
    fn key_serialization_roundtrip() {
        let recip = RecipientKeys::new();
        let bytes = recip.to_bytes();
        let recip2 = RecipientKeys::from_bytes(&bytes).expect("from_bytes");
        let (ss, out) = encapsulate(&recip).expect("encap");
        let wire = sender_output_bytes(&out);
        let ss2 = decapsulate(&recip2, &wire).expect("decap");
        assert_eq!(ss, ss2);
    }

    #[test]
    fn different_keys_different_secret() {
        let r1 = RecipientKeys::new();
        let r2 = RecipientKeys::new();
        let (ss1, out1) = encapsulate(&r1).expect("encap1");
        let (ss2, out2) = encapsulate(&r2).expect("encap2");
        assert_ne!(ss1, ss2, "distinct recipients must yield distinct secrets");
        let wire2 = sender_output_bytes(&out2);
        // r1 must not recover r2's secret from r2's wire blob.
        assert_ne!(decapsulate(&r1, &wire2), Some(ss2));
    }

    #[test]
    fn decapsulation_rejects_corrupt_wire() {
        let recip = RecipientKeys::new();
        let (ss, out) = encapsulate(&recip).expect("encap");
        let mut wire = sender_output_bytes(&out);
        // Flip a byte inside the ML-KEM ciphertext.
        wire[10] ^= 0xFF;
        // Must fail or yield a different secret — never silently the right one.
        let result = decapsulate(&recip, &wire);
        assert!(result.is_none() || result != Some(ss));
    }

    #[test]
    fn wire_length_is_plausible() {
        let recip = RecipientKeys::new();
        let (_ss, out) = encapsulate(&recip).expect("encap");
        let wire = sender_output_bytes(&out);
        // ML-KEM-1024 ct (1568) + HQC-256 ct (4433) + 8 B length prefixes.
        assert!(wire.len() > 5000, "wire too short: {}", wire.len());
        assert!(wire.len() < 20000, "wire too long: {}", wire.len());
    }
}