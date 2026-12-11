//! OPAQUE (simplified SPAKE2 + ECDH) key agreement.
//!
//! Uses the `p256::ecdh` EphemeralSecret + diffie_hellman path (P-256 is
//! the FIDO2/CTAP2 curve), then domain-separates the shared secret through
//! SHA3-512 with the `opaque-v1` context.

use p256::ecdh::EphemeralSecret;
use p256::PublicKey;
use sha3::Sha3_512;
use digest::Digest;

/// ECDH with a client ephemeral secret + server public key, then SHA3-512
/// domain separation. Returns a 32-byte shared key.
pub fn key_agreement(
    client_secret: &EphemeralSecret,
    server_public: &PublicKey,
) -> [u8; 32] {
    let shared = client_secret.diffie_hellman(server_public);
    let mut h = Sha3_512::new();
    h.update(b"opaque-v1");
    h.update(shared.raw_secret_bytes());
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}
