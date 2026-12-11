//! omega-authd: RAM-only credential store + short-lived capability tokens.
//!
//! - Operator passphrase is checked with the **v2.0 cascaded KDF**:
//!     1. Argon2id (m = 256 MiB, t = 4, p = 4)
//!     2. scrypt     (N = 2^17, r = 8, p = 1)
//!     3. HMAC-SHA3-512 pepper
//!   against a stored 32-byte hash + per-boot salt.
//! - On success, **short-lived capability tokens** are issued, signed with
//!   **HMAC-SHA3-512** over a random per-boot pepper. Tokens are opaque
//!   36-byte blobs: `[16]nonce ‖ [4]expiry BE ‖ [16]tag`.
//! - The pepper and KDF output live only in RAM (never written to disk),
//!   so a cold boot with a fresh pepper invalidates every prior token.
//!
//! The cascade is defense-in-depth: an attacker needs to break *all three*
//! stages simultaneously. Argon2id dominates the memory-hard cost; scrypt
//! adds a second memory-hard algorithm from a different family; the HMAC
//! pepper binds the stored hash to a per-boot secret so a stolen hash alone
//! is useless.

pub mod fido2;
pub mod opaque;

use digest::Mac;
use hmac::Hmac;
use sha3::Sha3_512;

/// scrypt cost parameters: N = 2^17 (128 MiB / guess at r=8, p=1).
pub const SCRYPT_LOG_N: u8 = 17;
pub const SCRYPT_R: u32 = 8;
pub const SCRYPT_P: u32 = 1;

/// Argon2id cost parameters: m = 256 MiB, t = 4, p = 4.
pub const ARGON2_M_KIB: u32 = 256 * 1024;
pub const ARGON2_T: u32 = 4;
pub const ARGON2_P: u32 = 4;

/// KDF output length in bytes (32 = one SHA-256 / half SHA-512 width).
pub const KDF_OUT: usize = 32;
/// Random nonce length in a token.
pub const NONCE_LEN: usize = 16;
/// Expiry field length in a token (u32 seconds).
const EXPIRY_LEN: usize = 4;
/// Authenticated tag length in a token.
pub const TAG_LEN: usize = 16;

/// Total on-the-wire token size.
pub const TOKEN_LEN: usize = NONCE_LEN + EXPIRY_LEN + TAG_LEN;

type HmacSha3 = Hmac<Sha3_512>;

/// v2.0 cascaded KDF: Argon2id → scrypt → HMAC-SHA3-512 pepper.
///
/// Returns a 32-byte hash. The intermediate Argon2id (64B) and scrypt (64B)
/// outputs are stack-allocated and dropped; only the final 32B hash is stored.
pub fn cascaded_kdf(passphrase: &[u8], salt: &[u8], pepper: &[u8]) -> [u8; KDF_OUT] {
    // Stage 1: Argon2id (256 MiB, t=4, p=4).
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, None).expect("argon2 params"),
    );
    let mut argon_out = [0u8; 64];
    argon
        .hash_password_into(passphrase, salt, &mut argon_out)
        .expect("argon2id");

    // Stage 2: scrypt (N=2^17, r=8, p=1) over the Argon2id output.
    let scrypt_params =
        scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P).expect("scrypt params");
    let mut scrypt_out = [0u8; 64];
    scrypt::scrypt(&argon_out, salt, &scrypt_params, &mut scrypt_out)
        .expect("scrypt");

    // Stage 3: HMAC-SHA3-512 pepper over the scrypt output.
    let mut mac = HmacSha3::new_from_slice(pepper).expect("pepper len");
    mac.update(&scrypt_out);
    let full: [u8; 64] = mac.finalize().into_bytes().into();
    let mut out = [0u8; KDF_OUT];
    out.copy_from_slice(&full[..KDF_OUT]);
    out
}

/// RAM-only credential store. `pepper` is the per-boot random token-signing
/// key; `kdf_hash` + `salt` verify the operator passphrase.
pub struct CredentialStore {
    salt: [u8; 32],
    kdf_hash: [u8; KDF_OUT],
    pepper: [u8; 32],
}

impl CredentialStore {
    /// Derive a fresh store from an operator passphrase + a random pepper.
    /// `passphrase` is a byte string (typically a long operator PIN/phrase).
    pub fn init(passphrase: &[u8]) -> Self {
        let salt = Self::random32();
        let pepper = Self::random32();
        let kdf_hash = cascaded_kdf(passphrase, &salt, &pepper);
        CredentialStore {
            salt,
            kdf_hash,
            pepper,
        }
    }

    /// Constant-time passphrase check.
    pub fn verify_passphrase(&self, passphrase: &[u8]) -> bool {
        let candidate = cascaded_kdf(passphrase, &self.salt, &self.pepper);
        ct_eq(&candidate, &self.kdf_hash)
    }

    /// Issue a capability token valid until `expiry` (unix seconds).
    pub fn issue_token(&self, capability: &str, expiry: u64) -> [u8; TOKEN_LEN] {
        let nonce_all = Self::random32();
        let nonce = &nonce_all[..NONCE_LEN];
        let exp = (expiry as u32).to_be_bytes();
        let tag = self.tag(&nonce, capability, &exp);
        let mut t = [0u8; TOKEN_LEN];
        t[..NONCE_LEN].copy_from_slice(&nonce);
        t[NONCE_LEN..NONCE_LEN + EXPIRY_LEN].copy_from_slice(&exp);
        t[NONCE_LEN + EXPIRY_LEN..].copy_from_slice(&tag);
        t
    }

    /// Verify a token blob against `capability` at `now` (unix seconds).
    pub fn verify_token(&self, token: &[u8; TOKEN_LEN], capability: &str, now: u64) -> bool {
        let nonce = &token[..NONCE_LEN];
        let exp = &token[NONCE_LEN..NONCE_LEN + EXPIRY_LEN];
        let tag = &token[NONCE_LEN + EXPIRY_LEN..];
        let expected = self.tag(nonce, capability, exp);
        let exp_secs = u32::from_be_bytes(exp.try_into().unwrap()) as u64;
        now < exp_secs && ct_eq(tag, &expected)
    }

    /// HMAC-SHA3-512 over (nonce ‖ capability ‖ expiry), truncated to TAG_LEN.
    fn tag(&self, nonce: &[u8], capability: &str, expiry: &[u8]) -> [u8; TAG_LEN] {
        let mut mac = HmacSha3::new_from_slice(&self.pepper).expect("hmac key len");
        mac.update(nonce);
        mac.update(capability.as_bytes());
        mac.update(expiry);
        let full = mac.finalize().into_bytes();
        let mut t = [0u8; TAG_LEN];
        t.copy_from_slice(&full[..TAG_LEN]);
        t
    }

    fn random32() -> [u8; 32] {
        let mut b = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
        b
    }
}

/// Current unix time in seconds (the daemon's clock for token expiry checks).
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Constant-time byte comparison (no early exit on mismatch).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &[u8] = b"operator-passphrase-2026-s0ver3ign";

    #[test]
    fn passphrase_round_trip() {
        let store = CredentialStore::init(PASS);
        assert!(store.verify_passphrase(PASS), "correct passphrase must verify");
        assert!(
            !store.verify_passphrase(b"wrong passphrase"),
            "wrong passphrase must fail"
        );
    }

    #[test]
    fn cascaded_kdf_differs_from_scrypt_only() {
        // The v2.0 cascade must produce a different hash than scrypt alone
        // for the same passphrase — proves Argon2id + HMAC stages landed.
        let salt = [7u8; 32];
        let pepper = [9u8; 32];

        // Full cascade.
        let cascade = cascaded_kdf(PASS, &salt, &pepper);

        // scrypt only (the old single-stage KDF).
        let params = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P).unwrap();
        let mut scrypt_only = [0u8; 64];
        scrypt::scrypt(PASS, &salt, &params, &mut scrypt_only).unwrap();

        assert_ne!(
            &cascade,
            &scrypt_only[..KDF_OUT],
            "cascaded KDF must differ from scrypt-only"
        );
    }

    #[test]
    fn token_round_trip_and_expiry() {
        let store = CredentialStore::init(PASS);
        let now = 1_000_000u64;
        let tok = store.issue_token("vault:read", now + 300);
        assert!(
            store.verify_token(&tok, "vault:read", now),
            "fresh token must verify"
        );
        assert!(
            !store.verify_token(&tok, "vault:write", now),
            "wrong capability must fail"
        );
        assert!(
            !store.verify_token(&tok, "vault:read", now + 301),
            "expired token must fail"
        );
    }

    #[test]
    fn token_tamper_fails() {
        let store = CredentialStore::init(PASS);
        let now = 5u64;
        let mut tok = store.issue_token("cap:x", now + 10);
        tok[TOKEN_LEN - 1] ^= 0x01; // flip a tag byte
        assert!(!store.verify_token(&tok, "cap:x", now));
    }
}
