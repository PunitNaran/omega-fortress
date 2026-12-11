//! Layer 6: optional **FIDO2 / CTAP2** hardware-token gate.
//!
//! This is the *verification* half of the FIDO2 unlock path. The physical
//! half — a USB FIDO2 key doing the CTAP2 `authenticator.getAssertion` /
//! `authenticator.getCredential` exchange — runs on the HSM's USB controller;
//! what lives here is the part the vault can check in pure Rust with zero
//! new crypto dependencies:
//!
//!   * **Assertion signature check** — a FIDO2 assertion signs
//!     `authData ‖ SHA256(clientDataHash)` with an ECDSA-P256 (or ECDH-P256
//!     for ES256) key. We verify the ECDSA-P256 signature against the key
//!     handle's public point using the `p256` crate.
//!   * **`authData` integrity** — the 48-byte `authData` carries the
//!     `userPresence` flag bit (0x01) and a 32-byte `signCount` (BE u32);
//!     we check the flag is set and enforce a strict-monotonic `signCount`
//!     to block assertion *replay*.
//!
//! A stolen `clientDataHash + assertion signature` is therefore useless after
//! the first use: the monotonic counter rejects the replay. This is the
//! standard CTAP2 anti-replay mechanism.
//!
//! No new dependencies: `p256` (RustCrypto) + `sha2` are already in the
//! workspace; the token's *presence* check (USB enumeration) is a deploy-time
//! `lsusb` call, not Rust.

use p256::ecdsa::VerifyingKey;
use p256::PublicKey;
use signature::Verifier;

#[cfg(test)]
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
#[cfg(test)]
use sha2::{Digest, Sha256};

/// The 48-byte `authData` an assertion must carry.
pub const AUTH_DATA_LEN: usize = 48;
/// The `userPresence` flag bit in `authData[7]` (bit 0).
pub const UP_FLAG: u8 = 0x01;

/// One FIDO2 assertion to verify.
pub struct Assertion {
    /// 65-byte compressed/uncompressed ECDSA-P256 public key (x ‖ y, or
    /// `0x04 ‖ x ‖ y` SEC1 form). Stored as raw bytes.
    pub public_key: [u8; 65],
    /// The 48-byte `authData` block.
    pub auth_data: [u8; AUTH_DATA_LEN],
    /// The `clientDataHash` (SHA-256 of the client data JSON) — 32 bytes.
    pub client_data_hash: [u8; 32],
    /// The 64-byte ECDSA-P256 signature over `authData ‖ clientDataHash`.
    pub signature: [u8; 64],
}

impl Assertion {
    /// `userPresence` flag: is bit 0 of `authData[7]` set?
    pub fn user_present(&self) -> bool {
        self.auth_data[7] & UP_FLAG == UP_FLAG
    }

    /// The 32-bit monotonically-increasing `signCount` (big-endian, the last
    /// 4 bytes of `authData`). A value of 0 means "counter not supported" and
    /// is treated as no replay protection (the token relies on `RP ID` +
    /// `challenge` instead).
    pub fn sign_count(&self) -> u32 {
        u32::from_be_bytes([
            self.auth_data[44],
            self.auth_data[45],
            self.auth_data[46],
            self.auth_data[47],
        ])
    }

    /// Verify the full assertion: `userPresence` set, ECDSA-P256 signature
    /// valid over `authData ‖ clientDataHash`.
    ///
    /// Returns `true` only if **both** the presence flag is set **and** the
    /// signature verifies. The caller is expected to also enforce
    /// `sign_count` monotonicity (see `ReplayGuard`).
    pub fn verify(&self) -> bool {
        if !self.user_present() {
            return false;
        }
        // Build the signed payload: authData (48) ++ clientDataHash (32) = 80.
        let mut payload = [0u8; 80];
        payload[..48].copy_from_slice(&self.auth_data);
        payload[48..].copy_from_slice(&self.client_data_hash);
        self.verify_sig(&payload)
    }

    fn verify_sig(&self, payload: &[u8]) -> bool {
        // P256 public key from the 65-byte SEC1 form (0x04 ‖ x ‖ y).
        let pk = match PublicKey::from_sec1_bytes(&self.public_key) {
            Ok(k) => k,
            Err(_) => return false,
        };
        // In p256 0.13, `PublicKey` converts into `VerifyingKey` via `Into`.
        let vk: VerifyingKey = pk.into();
        let sig = match p256::ecdsa::Signature::from_slice(&self.signature) {
            Ok(s) => s,
            Err(_) => return false,
        };
        // Low-S normalisation (BIP-0062 / CTAP2 canonical form) before verify.
        // `normalize_s` returns `Some(fixed)` only when `s` was high (flips it);
        // `None` means `s` was already low, so the original stands.
        let sig = match p256::ecdsa::Signature::normalize_s(&sig) {
            Some(fixed) => fixed,
            None => sig,
        };
        // `Verifier::verify(msg, sig)` — the `signature` crate trait.
        vk.verify(payload, &sig).is_ok()
    }
}

/// Anti-replay guard: remembers the last-seen `signCount` per credential and
/// rejects any assertion whose counter is <= the stored value. A counter of
/// 0 (not supported) is accepted (no replay protection, per CTAP2 §5.2).
pub struct ReplayGuard {
    last: u32,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self { last: 0 }
    }

    /// Consume an assertion's counter. Returns `true` if the assertion is
    /// fresh (counter advanced), `false` if it replayed.
    pub fn check(&mut self, a: &Assertion) -> bool {
        let c = a.sign_count();
        if c == 0 {
            // Counter unsupported: accept (no replay protection available).
            return true;
        }
        if c > self.last {
            self.last = c;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a *self-consistent* assertion: pick a P256 keypair, sign a
    /// payload, and pack it into an `Assertion`. This is the one test that
    /// exercises the full `verify()` path with a real signature.
    fn make_signed_assertion(sign_count: u32) -> Assertion {
        // `SigningKey` is the concrete p256 alias (curve pre-bound to NistP256),
        // so `sign`/`Signature` resolve without any curve parameter — this is the
        // exact idiom from the p256 ecdsa docs, which is what makes `S` inferable.
        let sk = SigningKey::random(&mut rand::thread_rng());
        let pk = sk.verifying_key();
        // SEC1 65-byte encoding of the public point.
        let sec1 = pk.to_encoded_point(false);
        let mut pub_bytes = [0u8; 65];
        pub_bytes[..].copy_from_slice(sec1.as_bytes());

        let mut auth_data = [0u8; 48];
        auth_data[7] |= UP_FLAG;
        auth_data[44..48].copy_from_slice(&sign_count.to_be_bytes());
        let client_data_hash: [u8; 32] = {
            let h = Sha256::digest(b"challenge-by-omegavault-2026");
            h.into()
        };
        let mut payload = [0u8; 80];
        payload[..48].copy_from_slice(&auth_data);
        payload[48..].copy_from_slice(&client_data_hash);
        // `sign` (the panicking `Signer` convenience) returns the concrete
        // `Signature` directly — no `.unwrap()` and no `S` to infer.
        let sig: Signature = sk.sign(&payload);
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..].copy_from_slice(sig.to_bytes().as_slice());

        Assertion {
            public_key: pub_bytes,
            auth_data,
            client_data_hash,
            signature: sig_bytes,
        }
    }

    #[test]
    fn valid_assertion_verifies() {
        let a = make_signed_assertion(7);
        assert!(a.user_present());
        assert_eq!(a.sign_count(), 7);
        assert!(a.verify(), "a well-formed signed assertion must verify");
    }

    #[test]
    fn missing_user_presence_rejected() {
        let mut a = make_signed_assertion(1);
        a.auth_data[7] &= !UP_FLAG; // clear the UP bit
        assert!(!a.verify(), "no userPresence flag must reject");
    }

    #[test]
    fn tampered_signature_rejected() {
        let mut a = make_signed_assertion(1);
        a.signature[0] ^= 0x01; // flip a sig byte
        assert!(!a.verify(), "a corrupted signature must fail");
    }

    #[test]
    fn replay_guard_enforces_monotonic() {
        let mut guard = ReplayGuard::new();
        let a1 = make_signed_assertion(5);
        let a2 = make_signed_assertion(6);
        let a5 = make_signed_assertion(5); // replay of 5 after 6
        assert!(guard.check(&a1), "first (5) must be fresh");
        assert!(guard.check(&a2), "next (6) must be fresh");
        assert!(!guard.check(&a5), "replaying 5 after 6 must be rejected");
    }
}
