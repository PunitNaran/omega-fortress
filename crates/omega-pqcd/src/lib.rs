//! omega-pqcd: stateless post-quantum crypto worker.
//!
//! - Lamport-Diffie one-time signature (WOTS-16 style, SHA3-256 chains)
//! - SLH-DSA-256s (FIPS 205) via the `slh_dsa` crate
//! - X25519 + ML-KEM-1024 (FIPS 203) + HQC-256 hybrid KEM
//! - ML-DSA-87 (FIPS 204) via `oqs`
//! - X-Wing HPKE combiner (domain-separated SHA3-512)
//! - Wesolowski-style VDF (iterated SHA3-512)
//! - ZK Sigma-protocol custodian proof
//! - Cascaded AEAD: SHA3-512 KDF → AES-256-GCM / XChaCha20-Poly1305

pub mod aead;
pub mod xchacha;
pub mod kem;
pub mod lamport;
pub mod slh;
pub mod mldsa;
/// Legacy alias: `falcon` module now hosts ML-DSA-87 (renamed in v3.0).
pub mod falcon {
    pub use crate::mldsa::*;
}
pub mod xwing;
pub mod vdf;
pub mod zk;
