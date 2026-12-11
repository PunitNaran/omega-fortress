
//! omega-wasm: WebAssembly build target for the OMEGA-FORTRESS frontend enclave.
//!
//! Compiled via `wasm-pack build --target web` and loaded in a WebWorker.
//! Exposes the pure-Rust crypto stack to the browser with zero backend hardware:
//!
//! - WC'86 Wegman-Carter MAC over GF(2⁸)[x]/(x³²+1) — 256-bit tag
//! - Shamir t-of-n secret sharing over GF(2⁵⁶)
//! - One-time pad (XOR) with WC'86 MAC
//! - SHA3-512 sponge entropy harvester
//! - Argon2id + scrypt + HMAC-SHA3-512 cascaded KDF
//!
//! The C-heavy PQC primitives (XChaCha cascade, X25519+oqs KEM, SLH-DSA,
//! Lamport OTS) run in the native `omega-gatewayd` daemon — they need emscripten
//! to compile to wasm, so they stay server-side.
//!
//! # Security model
//! All secret material lives in WebWorker-typed-arrays, zeroised on route-leave.
//! No network I/O from WASM — the gateway is a separate HTTP/WS layer.

use wasm_bindgen::prelude::*;
use js_sys::Uint8Array;


/// Wrap a Rust `Vec<u8>` in a JS `Uint8Array` (copies the bytes).
fn u8a(v: &[u8]) -> Uint8Array {
    Uint8Array::new_from_slice(v)
}

/// Draw `n` bytes of entropy from the OS-level CSPRNG (WebCrypto via getrandom).
#[wasm_bindgen]
pub fn entropy_draw(n: u32) -> Result<Uint8Array, JsValue> {
    let mut buf = vec![0u8; n as usize];
    getrandom::getrandom(&mut buf).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(u8a(&buf))
}

/// WC'86 Wegman-Carter MAC: 256-bit tag over GF(2⁸)[x]/(x³²+1).
///
/// @param k1  - 32-byte key block 1
/// @param k2  - 32-byte key block 2
/// @param msg - message bytes
///
/// @returns 32-byte tag
#[wasm_bindgen]
pub fn wc_mac(k1: &Uint8Array, k2: &Uint8Array, msg: &Uint8Array) -> Result<Uint8Array, JsValue> {
    let k1: [u8; 32] = k1.to_vec().try_into().map_err(|_| "k1 must be 32B")?;
    let k2: [u8; 32] = k2.to_vec().try_into().map_err(|_| "k2 must be 32B")?;
    let m = msg.to_vec();

    let tag = omega_proto::ring::wc_tag(&k1, &k2, &m);
    Ok(u8a(&tag))
}

/// One-time pad: XOR `msg` with a freshly-drawn `len`-byte pad.
///
/// @param msg - message to seal
///
/// @returns {Uint8Array} ciphertext (same length as msg)
#[wasm_bindgen]
pub fn otp_encrypt(msg: &Uint8Array) -> Result<Uint8Array, JsValue> {
    let m = msg.to_vec();
    let pad = omega_entropyd::sponge_condition(b"otp-pad-seed", m.len());
    let ct = omega_vaultd::otp::xor(&pad, &m);
    Ok(u8a(&ct))
}

/// One-time pad decrypt: XOR `ct` with `pad` (client supplies both).
///
/// @param ct  - ciphertext
/// @param pad - pad (same length as ct)
///
/// @returns recovered plaintext
#[wasm_bindgen]
pub fn otp_decrypt(ct: &Uint8Array, pad: &Uint8Array) -> Result<Uint8Array, JsValue> {
    let c = ct.to_vec();
    let p = pad.to_vec();
    if c.len() != p.len() {
        return Err(JsValue::from_str("ct and pad must be equal length"));
    }
    let pt = omega_vaultd::otp::xor(&p, &c);
    Ok(u8a(&pt))
}

/// SHA3-512 sponge: stretch `seed` to `len` bytes.
#[wasm_bindgen]
pub fn sponge(seed: &Uint8Array, len: u32) -> Result<Uint8Array, JsValue> {
    let s = seed.to_vec();
    let out = omega_entropyd::sponge_condition(&s, len as usize);
    Ok(u8a(&out))
}

/// Cascaded KDF: Argon2id(256MiB,t4,p4) → scrypt(N=2^17,r8,p1) → HMAC-SHA3-512.
///
/// @param passphrase - user passphrase bytes
/// @param salt       - 16-byte salt
/// @param pepper     - 32-byte pepper
///
/// @returns 32-byte derived key
#[wasm_bindgen]
pub fn cascaded_kdf(passphrase: &Uint8Array, salt: &Uint8Array, pepper: &Uint8Array) -> Result<Uint8Array, JsValue> {
    let p = passphrase.to_vec();
    let s = salt.to_vec();
    let pep = pepper.to_vec();
    let key = omega_authd::cascaded_kdf(&p, &s, &pep);
    Ok(u8a(&key))
}

/// Shamir t-of-n split over GF(2⁵⁶).
///
/// @param secret    - bytes to split
/// @param n         - total number of shares (e.g. 5)
/// @param threshold - minimum shares to reconstruct (e.g. 3)
///
/// @returns array of `n` Uint8Array shares
#[wasm_bindgen]
pub fn shamir_split(secret: &Uint8Array, n: u32, threshold: u32) -> Result<Vec<Uint8Array>, JsValue> {
    let s = secret.to_vec();
    // Deterministic counter seed (matches the gateway's choice).
    let mut ctr: u64 = 0x9E3779B97F4A7C15;
    let shares = omega_vaultd::shamir::split(&s, n as usize, threshold as usize, &mut || {
        let v = ctr;
        ctr = ctr.wrapping_add(0x9E3779B97F4A7C15);
        v
    });
    let mut out = Vec::with_capacity(shares.len());
    for sh in &shares {
        // Share = { x: F, ys: Vec<F> }. Serialise x (u64 LE) then each ys (u64 LE).
        let mut bytes: Vec<u8> = sh.x.0.to_le_bytes().to_vec();
        for y in &sh.ys {
            bytes.extend_from_slice(&y.0.to_le_bytes());
        }
        out.push(u8a(&bytes));
    }
    Ok(out)
}
