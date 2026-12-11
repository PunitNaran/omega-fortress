//! FALCON-512 sign/verify via the `oqs` crate (feature `falcon`).
//!
//! The `oqs` `sign`/`verify` calls take owned `SecretKey`/`PublicKey` types
//! (auto-ref'd through the `newtype_buffer!` `From` impls), so byte slices
//! must be length-checked with `secret_key_from_bytes` / `public_key_from_bytes`
//! before use.

use oqs::sig::{Algorithm, Sig};

/// FALCON-512 secret + public key as raw byte vectors.
pub fn keygen() -> (Vec<u8>, Vec<u8>) {
    let sig = Sig::new(Algorithm::Falcon512).expect("falcon-512 disabled");
    let (pk, sk) = sig.keypair().expect("falcon keygen");
    (sk.into_vec(), pk.into_vec())
}

/// Sign `msg` with an FALCON-512 secret key (raw bytes).
pub fn sign(sk: &[u8], msg: &[u8]) -> Vec<u8> {
    let sig = Sig::new(Algorithm::Falcon512).expect("falcon-512 disabled");
    let sk_ref = sig
        .secret_key_from_bytes(sk)
        .expect("falcon sk length");
    let s = sig
        .sign(msg, &sk_ref)
        .expect("falcon sign");
    s.into_vec()
}

/// Verify an FALCON-512 signature (raw bytes) against `msg` + `pk`.
pub fn verify(pk: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    let sig = Sig::new(Algorithm::Falcon512).expect("falcon-512 disabled");
    let pk_ref = sig
        .public_key_from_bytes(pk)
        .expect("falcon pk length");
    let sig_ref = sig
        .signature_from_bytes(signature)
        .expect("falcon sig length");
    sig.verify(msg, sig_ref, &pk_ref).is_ok()
}
