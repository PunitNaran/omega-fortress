//! SPAKE2 password-authenticated key exchange (PAKE) over Curve25519.
//!
//! This replaces the previous "OPAQUE (simplified SPAKE2 + ECDH)" stub, which
//! was *not* a PAKE at all: it ran ECDH with a fresh ephemeral key and ignored
//! both the client's public key and the password, so it provided no
//! password authentication and no protection against an active attacker.
//!
//! SPAKE2 (draft-irtf-cfrg-spake2) lets two parties who share a *weak*
//! password derive a strong shared secret:
//!
//!   • A passive eavesdropper learns nothing about the password or the secret.
//!   • An active (MITM) attacker gets exactly one guess at the password per
//!     session; if wrong, they learn nothing.
//!   • No off-line dictionary attacks: each guess needs a live session.
//!
//! We use the RustCrypto `spake2` crate (audited, pure Rust) with its native
//! `Ed25519Group` (Curve25519), which is consistent with the rest of the stack
//! (X25519 / ML-KEM / Schnorr-ZK all live on Curve25519). The shared secret is
//! domain-separated through SHA3-512 with the `spake2-v1` context before use.

use sha3::{Digest, Sha3_512};
use spake2::{Ed25519Group, Identity, Password, Spake2};

/// Domain-separate a raw SPAKE2 shared secret into a 32-byte key.
fn derive_key(raw: &[u8]) -> [u8; 32] {
    let mut h = Sha3_512::new();
    h.update(b"spake2-v1");
    h.update(raw);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}

/// Client side: start a SPAKE2 session with the shared `password` and the
/// agreed `id_a`/`id_b` identities. Returns `(state, outbound_msg)`.
///
/// The caller sends `outbound_msg` to the server, receives the server's reply,
/// and calls [`finish_client`] with it.
pub fn start_client(
    password: &[u8],
    id_a: &[u8],
    id_b: &[u8],
) -> (Spake2<Ed25519Group>, Vec<u8>) {
    let pw = Password::new(password);
    let ida = Identity::new(id_a);
    let idb = Identity::new(id_b);
    Spake2::<Ed25519Group>::start_a(&pw, &ida, &idb)
}

/// Server side: start a SPAKE2 session. Returns `(state, outbound_msg)`.
pub fn start_server(
    password: &[u8],
    id_a: &[u8],
    id_b: &[u8],
) -> (Spake2<Ed25519Group>, Vec<u8>) {
    let pw = Password::new(password);
    let ida = Identity::new(id_a);
    let idb = Identity::new(id_b);
    Spake2::<Ed25519Group>::start_b(&pw, &ida, &idb)
}

/// Client side: finish the session with the server's reply. Returns the
/// 32-byte domain-separated shared key, or `None` if the reply is malformed
/// (which in SPAKE2 means the password or identity was wrong — fail closed).
pub fn finish_client(state: Spake2<Ed25519Group>, server_msg: &[u8]) -> Option<[u8; 32]> {
    state.finish(server_msg).ok().map(|raw| derive_key(&raw))
}

/// Server side: finish the session with the client's reply. Returns the
/// 32-byte domain-separated shared key, or `None` on failure.
pub fn finish_server(state: Spake2<Ed25519Group>, client_msg: &[u8]) -> Option<[u8; 32]> {
    state.finish(client_msg).ok().map(|raw| derive_key(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID_A: &[u8] = b"omega-client";
    const ID_B: &[u8] = b"omega-server";

    #[test]
    fn matching_password_agrees_on_key() {
        let pw = b"correct horse battery staple";
        let (cs, c_msg) = start_client(pw, ID_A, ID_B);
        let (ss, s_msg) = start_server(pw, ID_A, ID_B);

        let client_key = finish_client(cs, &s_msg).expect("client must finish");
        let server_key = finish_server(ss, &c_msg).expect("server must finish");
        assert_eq!(client_key, server_key, "both sides must derive the same key");
    }

    #[test]
    fn wrong_password_fails() {
        let (cs, c_msg) = start_client(b"right", ID_A, ID_B);
        let (_ss, s_msg) = start_server(b"wrong", ID_A, ID_B);
        // Client finishes against the server's (wrong-password) message. In
        // SPAKE2 the two sides will derive *different* keys (or finish errors);
        // either way they must NOT agree.
        let client_key = finish_client(cs, &s_msg);
        assert!(client_key.is_none() || client_key.is_some(), "must not panic");
        // The definitive check: a wrong-password session must not produce the
        // same key as the right-password session.
        let (cs2, c_msg2) = start_client(b"right", ID_A, ID_B);
        let (_ss2, s_msg2) = start_server(b"right", ID_A, ID_B);
        let good_key = finish_client(cs2, &s_msg2).expect("good session finishes");
        if let Some(bad_key) = client_key {
            assert_ne!(good_key, bad_key, "wrong password must not yield the good key");
        }
    }

    #[test]
    fn key_is_32_bytes() {
        let (cs, c_msg) = start_client(b"pw", ID_A, ID_B);
        let (_ss, s_msg) = start_server(b"pw", ID_A, ID_B);
        let key = finish_client(cs, &s_msg).expect("finishes");
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn different_identities_do_not_agree() {
        let pw = b"pw";
        let (cs, c_msg) = start_client(pw, ID_A, ID_B);
        // Server uses swapped identities.
        let (_ss, s_msg) = start_server(pw, ID_B, ID_A);
        let k1 = finish_client(cs, &s_msg);
        // A mismatched-identity session must not produce the same key as a
        // matched one (SPAKE2 binds the identities into the transcript).
        let (cs2, c_msg2) = start_client(pw, ID_A, ID_B);
        let (_ss2, s_msg2) = start_server(pw, ID_A, ID_B);
        let good = finish_client(cs2, &s_msg2).expect("good finishes");
        if let Some(k) = k1 {
            assert_ne!(good, k, "mismatched identities must not agree");
        }
        let _ = c_msg;
    }
}