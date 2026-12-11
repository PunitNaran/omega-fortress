//! omega-pqcd: stateless post-quantum crypto worker.
//!
//! - Lamport-Diffie one-time signature (WOTS-16 style, SHA3-256 chains)
//! - SLH-DSA-256s (FIPS 205) via the `slh_dsa` crate
//! - X25519 + FrodoKEM-1344 + HQC-256 hybrid KEM
//! - FALCON-512 via `oqs` (feature `falcon`)
//! - X-Wing HPKE combiner (domain-separated SHA3-512)
//! - Wesolowski-style VDF (iterated SHA3-512)
//! - ZK Sigma-protocol custodian proof
//! - Cascaded AEAD: SHA3-512 KDF → AES-256-GCM / XChaCha20-Poly1305

pub mod aead;
pub mod xchacha;
pub mod kem;
pub mod lamport;
pub mod slh;
pub mod falcon;
pub mod xwing;
pub mod vdf;
pub mod zk;
