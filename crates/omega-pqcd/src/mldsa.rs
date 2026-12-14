//! ML-DSA-87 (FIPS 204, Category 5) sign/verify via the `oqs` crate.
//!
//! Replaces FALCON-512 (v2.0): FALCON-512 is a Category-1 scheme — far below
//! the 256-bit security level the rest of the stack targets — and its FIPS
//! standardization (FN-DSA / FIPS 206) is still draft. ML-DSA-87 is final
//! (FIPS 204, August 2024) at the highest NIST category, matching the
//! ML-KEM-1024 / HQC-256 choices elsewhere in the stack.
//!
//! The `oqs` `sign`/`verify` calls take owned `SecretKey`/`PublicKey` types
//! (auto-ref'd through the `newtype_buffer!` `From` impls), so byte slices
//! must be length-checked with `secret_key_from_bytes` / `public_key_from_bytes`
//! before use.

use oqs::sig::{Algorithm, Sig};

/// ML-DSA-87 secret + public key as raw byte vectors.
pub fn keygen() -> (Vec<u8>, Vec<u8>) {
    let sig = Sig::new(Algorithm::MlDsa87).expect("ML-DSA-87 disabled");
    let (pk, sk) = sig.keypair().expect("ML-DSA keygen");
    (sk.into_vec(), pk.into_vec())
}

/// Sign `msg` with an ML-DSA-87 secret key (raw bytes).
pub fn sign(sk: &[u8], msg: &[u8]) -> Vec<u8> {
    let sig = Sig::new(Algorithm::MlDsa87).expect("ML-DSA-87 disabled");
    let sk_ref = sig
        .secret_key_from_bytes(sk)
        .expect("ML-DSA sk length");
    let s = sig.sign(msg, &sk_ref).expect("ML-DSA sign");
    s.into_vec()
}

/// Verify an ML-DSA-87 signature (raw bytes) against `msg` + `pk`.
pub fn verify(pk: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    let sig = Sig::new(Algorithm::MlDsa87).expect("ML-DSA-87 disabled");
    let pk_ref = sig
        .public_key_from_bytes(pk)
        .expect("ML-DSA pk length");
    let sig_ref = sig
        .signature_from_bytes(signature)
        .expect("ML-DSA sig length");
    sig.verify(msg, sig_ref, &pk_ref).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa87_sign_verify_roundtrip() {
        let (sk, pk) = keygen();
        let msg = b"omega-fortress ml-dsa-87 test message";
        let sig = sign(&sk, msg);
        assert!(verify(&pk, msg, &sig), "valid signature must verify");
    }

    #[test]
    fn mldsa87_rejects_tampered_message() {
        let (sk, pk) = keygen();
        let msg = b"original message";
        let sig = sign(&sk, msg);
        assert!(!verify(&pk, b"tampered message", &sig));
    }

    #[test]
    fn mldsa87_rejects_tampered_signature() {
        let (sk, pk) = keygen();
        let msg = b"some message";
        let mut sig = sign(&sk, msg);
        sig[0] ^= 0xFF;
        assert!(!verify(&pk, msg, &sig));
    }

    #[test]
    fn mldsa87_key_sizes() {
        let (sk, pk) = keygen();
        // oqs returns the *expanded* ML-DSA-87 secret key (4896 B = 4032 B
        // seed form + 864 B expanded material), and the FIPS 204 public key
        // (2592 B). Signature size is fixed at 4627 B.
        assert_eq!(sk.len(), 4896, "ML-DSA-87 expanded secret key size");
        assert_eq!(pk.len(), 2592, "ML-DSA-87 public key size");
        let sig = sign(&sk, b"x");
        assert_eq!(sig.len(), 4627, "ML-DSA-87 signature size");
    }
}