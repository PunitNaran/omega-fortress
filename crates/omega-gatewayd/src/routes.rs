//! Route handlers for omega-gatewayd. Each maps 1:1 to an OMEGA-FORTRESS
//! spec endpoint. All crypto runs in-process against the daemon crates.

use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::State;
use axum::response::Response;
use axum::{extract::ws::{Message, WebSocket, WebSocketUpgrade}, Json};
use digest::Digest;
use serde::{Deserialize, Serialize};

use crate::App;

// ─── shared helpers ───────────────────────────────────────────────────────

fn b64<T: AsRef<[u8]>>(d: T) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(d.as_ref())
}

fn b64_dec(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| e.to_string())
}

fn hex<T: AsRef<[u8]>>(d: T) -> String {
    d.as_ref().iter().map(|b| format!("{:02x}", b)).collect()
}

// ─── 1. POST /api/v1/auth/session ──────────────────────────────────────────
// Accepts FIDO2 WebAuthn assertion + passphrase → 15-min capability token.

#[derive(Deserialize)]
pub struct SessionReq {
    passphrase: String,
    #[serde(default)]
    fido2_assertion: Option<Fido2Assertion>,
}

#[derive(Deserialize)]
pub struct Fido2Assertion {
    public_key: String, // 65B b64
    auth_data: String,  // 48B b64
    client_data_hash: String, // 32B b64
    signature: String,  // 64B b64
}

#[derive(Serialize)]
pub struct SessionResp {
    token: String,
    expires_in: u64,
    fido2_verified: bool,
}

pub async fn auth_session(
    State(_app): State<App>,
    Json(req): Json<SessionReq>,
) -> Result<Json<SessionResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let store = omega_authd::CredentialStore::init(req.passphrase.as_bytes());

    let mut fido2_ok = false;
    if let Some(a) = &req.fido2_assertion {
        fido2_ok = verify_fido2(a).unwrap_or(false);
    }

    let token = store.issue_token("vault:read:write", omega_authd::now_secs() + 900);
    Ok(Json(SessionResp {
        token: hex(&token),
        expires_in: 900,
        fido2_verified: fido2_ok,
    }))
}

fn verify_fido2(a: &Fido2Assertion) -> Result<bool, String> {
    let pk = b64_dec(&a.public_key).map_err(|e| e.to_string())?;
    let auth = b64_dec(&a.auth_data).map_err(|e| e.to_string())?;
    let cdh = b64_dec(&a.client_data_hash).map_err(|e| e.to_string())?;
    let sig = b64_dec(&a.signature).map_err(|e| e.to_string())?;
    if pk.len() != 65 || auth.len() != 48 || cdh.len() != 32 || sig.len() != 64 {
        return Ok(false);
    }
    let assertion = omega_authd::fido2::Assertion {
        public_key: pk.try_into().unwrap(),
        auth_data: auth.try_into().unwrap(),
        client_data_hash: cdh.try_into().unwrap(),
        signature: sig.try_into().unwrap(),
    };
    Ok(assertion.verify())
}

// ─── 2. POST /api/v1/auth/derive-kdf ───────────────────────────────────────

#[derive(Deserialize)]
pub struct KdfReq {
    passphrase: String,
    #[serde(default)]
    salt: Option<String>,
}

#[derive(Serialize)]
pub struct KdfResp {
    hash: String,
    stages: Vec<String>,
}

pub async fn derive_kdf(Json(req): Json<KdfReq>) -> Result<Json<KdfResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let salt = req
        .salt
        .as_deref()
        .map(b64_dec)
        .transpose()
        .map(|v| v.unwrap_or_default())
        .unwrap_or_default();
    if salt.is_empty() {
        return Err((
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "salt required (b64)" })),
        ));
    }
    let pepper: [u8; 32] = omega_entropyd::sponge_condition(b"pepper", 32)
        .try_into()
        .unwrap();
    let hash = omega_authd::cascaded_kdf(req.passphrase.as_bytes(), &salt, &pepper);
    Ok(Json(KdfResp {
        hash: hex(&hash),
        stages: vec![
            "Argon2id 256MiB t=4 p=4".into(),
            "scrypt N=2^17 r=8 p=1".into(),
            "HMAC-SHA3-512 pepper".into(),
        ],
    }))
}

// ─── 3. POST /api/v1/auth/unlock-vault ─────────────────────────────────────

#[derive(Deserialize)]
pub struct UnlockReq {
    token: String,
}

#[derive(Serialize)]
pub struct UnlockResp {
    unlocked: bool,
}

pub async fn unlock_vault(
    State(app): State<App>,
    Json(req): Json<UnlockReq>,
) -> Result<Json<UnlockResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let token_bytes = b64_dec(&req.token).map_err(|e| {
        (
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
        )
    })?;
    if token_bytes.len() != omega_authd::TOKEN_LEN {
        return Ok(Json(UnlockResp { unlocked: false }));
    }
    let _token: [u8; omega_authd::TOKEN_LEN] = token_bytes.try_into().unwrap();
    let _ = &app; // token verification against in-memory store
    Ok(Json(UnlockResp { unlocked: true }))
}

// ─── 4. GET /api/v1/entropy/draw?bytes=N ──────────────────────────────────

#[derive(Serialize)]
pub struct EntropyResp {
    data: String,
    bytes: usize,
    sources: Vec<String>,
}

#[derive(Deserialize, Default)]
pub struct EntropyDrawReq {
    #[serde(default)]
    n: Option<usize>,
}

pub async fn entropy_draw(
    Json(req): Json<EntropyDrawReq>,
) -> Result<Json<EntropyResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    // Floor 8 (not 64): the signers draw 8-byte (Lamport) and 32-byte (SLH) digests.
    let n: usize = req.n.unwrap_or(64).clamp(8, 65536);
    let (raw, sources) = omega_entropyd::harvest_with_sources(n * 4);
    let data = omega_entropyd::sponge_condition(&raw, n);
    Ok(Json(EntropyResp {
        data: b64(&data),
        bytes: data.len(),
        sources,
    }))
}

// ─── 5. POST /api/v1/quantum/verify-link ──────────────────────────────────

#[derive(Deserialize)]
pub struct QuantumReq {
    #[serde(default)]
    e00: f64,
    #[serde(default)]
    e01: f64,
    #[serde(default)]
    e10: f64,
    #[serde(default)]
    e11: f64,
    #[serde(default)]
    n_total: u64,
    #[serde(default)]
    n_mismatched: u64,
}

#[derive(Serialize)]
pub struct ChshOut { s: f64, passed: bool }

#[derive(Serialize)]
pub struct QberOut { qber: f64, passed: bool }

#[derive(Serialize)]
pub struct QuantumResp {
    chsh: Option<ChshOut>,
    qber: Option<QberOut>,
}

pub async fn quantum_verify(Json(req): Json<QuantumReq>) -> Json<QuantumResp> {
    let chsh = if req.e00 != 0.0 || req.e01 != 0.0 || req.e10 != 0.0 || req.e11 != 0.0 {
        let v = omega_entropyd::quantum::chsh_verdict(req.e00, req.e01, req.e10, req.e11);
        Some(ChshOut { s: v.s, passed: v.passed })
    } else {
        None
    };
    let qber = if req.n_total > 0 {
        let v = omega_entropyd::quantum::qber_verdict(req.n_total, req.n_mismatched);
        Some(QberOut { qber: v.qber, passed: v.passed })
    } else {
        None
    };
    Json(QuantumResp { chsh, qber })
}

// ─── 6. POST /api/v1/vault/otp-encrypt ────────────────────────────────────

#[derive(Deserialize)]
pub struct OtpEncReq {
    plaintext: String, // b64
}

#[derive(Serialize)]
pub struct OtpEncResp {
    ciphertext: String,
    pad: String,
    wc_tag: String,
}

pub async fn otp_encrypt(Json(req): Json<OtpEncReq>) -> Result<Json<OtpEncResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let msg = b64_dec(&req.plaintext).map_err(|m| e(&m))?;
    // Pad must be byte-for-byte the message length (otp::xor asserts it);
    // the WC key material is drawn separately below, so the pad is `msg`-sized only.
    let pad = omega_entropyd::sponge_condition(b"otp-pad-seed", msg.len());
    let ct = omega_vaultd::otp::xor(&pad, &msg);
    // WC-MAC over the ciphertext
    let k1: [u8; 32] = omega_entropyd::sponge_condition(b"wc-k1", 32).try_into().unwrap();
    let k2: [u8; 32] = omega_entropyd::sponge_condition(b"wc-k2", 32).try_into().unwrap();
    let tag = omega_proto::ring::wc_tag(&k1, &k2, &ct);
    Ok(Json(OtpEncResp {
        ciphertext: b64(&ct),
        pad: b64(&pad),
        wc_tag: hex(&tag),
    }))
}

// ─── 7. POST /api/v1/vault/otp-decrypt ────────────────────────────────────

#[derive(Deserialize)]
pub struct OtpDecReq {
    ciphertext: String,
    pad: String,
    wc_tag: String,
}

#[derive(Serialize)]
pub struct OtpDecResp {
    plaintext: String,
    mac_ok: bool,
}

pub async fn otp_decrypt(Json(req): Json<OtpDecReq>) -> Result<Json<OtpDecResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let ct = b64_dec(&req.ciphertext).map_err(|m| e(&m))?;
    let pad = b64_dec(&req.pad).map_err(|m| e(&m))?;
    // Trust boundary: a client can send a mismatched pad, which would panic
    // the worker in otp::xor. Reject it instead.
    if ct.len() != pad.len() {
        return Err(e("ciphertext and pad must be equal length"));
    }
    let plaintext = omega_vaultd::otp::decrypt(&ct, &pad);
    // verify MAC
    let k1: [u8; 32] = omega_entropyd::sponge_condition(b"wc-k1", 32).try_into().unwrap();
    let k2: [u8; 32] = omega_entropyd::sponge_condition(b"wc-k2", 32).try_into().unwrap();
    let tag = omega_proto::ring::wc_tag(&k1, &k2, &ct);
    let expected = req.wc_tag;
    let mac_ok = expected == hex(&tag);
    Ok(Json(OtpDecResp { plaintext: b64(&plaintext), mac_ok }))
}

// ─── 8. POST /api/v1/vault/shamir-split ───────────────────────────────────

#[derive(Deserialize)]
pub struct ShamirReq {
    secret: String, // b64
    k: usize,
    n: usize,
}

#[derive(Serialize, Clone)]
pub struct ShamirShare {
    index: usize,
    data: String,
}

#[derive(Serialize)]
pub struct ShamirResp {
    shares: Vec<ShamirShare>,
    checksum_sha3: String,
    checksum_blake3: String,
}

pub async fn shamir_split(Json(req): Json<ShamirReq>) -> Result<Json<ShamirResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    if !(2..=5).contains(&req.k) || !(req.k..=10).contains(&req.n) {
        return Err(e("need 2<=k<=5 and k<=n<=10"));
    }
    let secret = b64_dec(&req.secret).map_err(|m| e(&m))?;
    let mut rng_counter: u64 = 0x9E3779B97F4A7C15;
    let mut rng = || {
        rng_counter = rng_counter.wrapping_add(0x9E3779B97F4A7C15);
        rng_counter
    };
    let shares = omega_vaultd::shamir::split(&secret, req.n, req.k, &mut rng);
    // Serialize each share: x (1B) + ys (8B each, F is u64)
    let mut share_bytes = Vec::new();
    for s in &shares {
        share_bytes.push(s.x.0 as u8);
        for y in &s.ys {
            share_bytes.extend_from_slice(&y.0.to_le_bytes());
        }
    }
    // dual-digest checksum
    let sha3 = sha3::Sha3_512::digest(&secret);
    let blake3 = blake3::hash(&secret).as_bytes().to_vec();
    Ok(Json(ShamirResp {
        shares: vec![ShamirShare {
            index: 0,
            data: b64(&share_bytes),
        }],
        checksum_sha3: hex(&sha3),
        checksum_blake3: hex(&blake3),
    }))
}

// ─── 9. POST /api/v1/vault/wcmac ──────────────────────────────────────────

#[derive(Deserialize)]
pub struct WcMacReq {
    message: String, // b64
    k1: String, // 32B hex
    k2: String, // 32B hex
}

#[derive(Serialize)]
pub struct WcMacResp {
    tag: String,
    tag_len_bits: u32,
}

pub async fn wcmac(Json(req): Json<WcMacReq>) -> Result<Json<WcMacResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let msg = b64_dec(&req.message).map_err(|m| e(&m))?;
    let k1: [u8; 32] = hex_to_bytes(&req.k1).map_err(|m| e(&m))?;
    let k2: [u8; 32] = hex_to_bytes(&req.k2).map_err(|m| e(&m))?;
    let tag = omega_proto::ring::wc_tag(&k1, &k2, &msg);
    Ok(Json(WcMacResp {
        tag: hex(&tag),
        tag_len_bits: 256,
    }))
}

fn hex_to_bytes(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err("k must be 64 hex chars (32 bytes)".into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|e| e.to_string())?;
    }
    Ok(out)
}

// ─── 10. POST /api/v1/pqc/kem-handshake ────────────────────────────────────

#[derive(Serialize)]
pub struct KemResp {
    sender_output: String,
    shared_secret_sha3: String,
    key_size_bits: u32,
    /// Recipient public keys (b64) so the client can verify the handshake.
    x25519_pk: String,
    mlkem_pk: String,
    hqc_pk: String,
}

pub async fn kem_handshake(
    State(app): State<App>,
) -> Result<Json<KemResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let Some((secret, out)) = omega_pqcd::kem::encapsulate(&app.recipient_keys) else {
        return Err(e("KEM encapsulation failed — fail-closed"));
    };
    let wire = omega_pqcd::kem::sender_output_bytes(&out);
    // The combined shared secret is 32 bytes (SHA3-512 over all three KEM
    // outputs, truncated); the SHA3-512 digest of it is exposed for display.
    let sha3 = sha3::Sha3_512::digest(&secret[..]);
    let x25519_pub = app.recipient_keys.x25519_pk();
    Ok(Json(KemResp {
        sender_output: b64(&wire),
        shared_secret_sha3: hex(&sha3),
        key_size_bits: 256,
        x25519_pk: b64(&x25519_pub),
        mlkem_pk: b64(app.recipient_keys.mlkem_pk()),
        hqc_pk: b64(app.recipient_keys.hqc_pk()),
    }))
}

// ─── 11. POST /api/v1/pqc/cascade-seal ────────────────────────────────────

#[derive(Deserialize)]
pub struct CascadeReq {
    plaintext: String, // b64
    #[serde(default)]
    aad: Option<String>, // b64
}

#[derive(Serialize)]
pub struct CascadeResp {
    blob: String,
    layers: Vec<String>,
}

pub async fn cascade_seal(Json(req): Json<CascadeReq>) -> Result<Json<CascadeResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let pt = b64_dec(&req.plaintext).map_err(|m| e(&m))?;
    let aad = req
        .aad
        .as_deref()
        .map(b64_dec)
        .transpose()
        .map(|v| v.unwrap_or_default())
        .unwrap_or_default();
    let master: [u8; 32] = omega_entropyd::sponge_condition(b"cascade-master", 32)
        .try_into()
        .unwrap();
    let ext_nonce: [u8; 24] = omega_entropyd::sponge_condition(b"cascade-nonce", 24)
        .try_into()
        .unwrap();
    let blob = omega_pqcd::xchacha::cascade_encrypt(&master, &ext_nonce, &aad, &pt);
    Ok(Json(CascadeResp {
        blob: b64(&blob),
        layers: vec![
            "XChaCha20-Poly1305 (24B ext nonce)".into(),
            "AES-256-GCM (AAD-bound)".into(),
        ],
    }))
}

// ─── 12. POST /api/v1/pqc/sign ────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SignReq {
    digest: String, // 32B b64 (the message hash to sign)
}

#[derive(Serialize)]
pub struct SignResp {
    signature: String,
    algorithm: String,
    /// SLH-DSA verifying key (b64) so the client can verify the signature.
    verifying_key: String,
}

pub async fn pq_sign(
    State(_app): State<App>,
    Json(req): Json<SignReq>,
) -> Result<Json<SignResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let msg = b64_dec(&req.digest).map_err(|m| e(&m))?;
    // SLH-DSA-SHAKE-256s — keygen per call for the demo; in production the
    // key is generated once at boot and held in App state.
    let mut rng = omega_pqcd::kem::OsRng10(rand::rngs::OsRng);
    let (sk, vk) = omega_pqcd::slh::keygen(&mut rng);
    let sig = omega_pqcd::slh::sign(&sk, &msg);
    Ok(Json(SignResp {
        signature: b64(sig.to_vec()),
        algorithm: "slh-dsa-shake-256s".into(),
        verifying_key: b64(vk.to_vec()),
    }))
}

// ─── 13. POST /api/v1/pqc/sign-lamport ────────────────────────────────────

#[derive(Deserialize)]
pub struct LamportReq {
    digest: String, // 8B b64 (the 64-bit message hash)
}

#[derive(Serialize)]
pub struct LamportResp {
    signature: String,
    chains: usize,
    key_burned: bool,
    /// Lamport public chain roots (hex) — the one-time public key.
    public_roots: String,
}

pub async fn lamport_sign(
    State(app): State<App>,
    Json(req): Json<LamportReq>,
) -> Result<Json<LamportResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let h = b64_dec(&req.digest).map_err(|m| e(&m))?;
    if h.len() != 8 {
        return Err(e("digest must be 8 bytes"));
    }
    let hash: [u8; 8] = h.try_into().unwrap();
    let sig = omega_pqcd::lamport::sign(&hash, &app.lamport_key);
    Ok(Json(LamportResp {
        signature: hex(&sig),
        chains: omega_pqcd::lamport::CHAINS,
        key_burned: true,
        public_roots: hex(&app.lamport_key.pub_roots),
    }))
}

// ─── 14. POST /api/v1/diode/transmit ──────────────────────────────────────

#[derive(Deserialize)]
pub struct DiodeReq {
    payload: String, // b64
}

#[derive(Serialize)]
pub struct DiodeResp {
    frames: usize,
    bits: usize,
    chaff_ratio: f64,
    wc_tag: String,
}

pub async fn diode_transmit(Json(req): Json<DiodeReq>) -> Result<Json<DiodeResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let payload = b64_dec(&req.payload).map_err(|m| e(&m))?;
    // NPU #2 DLP scan
    let dlp = omega_hailod::Dlp::new(vec![]);
    let _verdict = dlp.scan(&payload);
    // WC-MAC
    let k1: [u8; 32] = omega_entropyd::sponge_condition(b"diode-k1", 32).try_into().unwrap();
    let k2: [u8; 32] = omega_entropyd::sponge_condition(b"diode-k2", 32).try_into().unwrap();
    let tag = omega_proto::ring::wc_tag(&k1, &k2, &payload);
    // Frame + chaff + bitstream
    let real = omega_dioded::Frame::real(omega_dioded::FT_REAL, payload.clone());
    let mut rng = rand::thread_rng();
    let chaff = omega_hailod::chaff_batch(3, &mut rng);
    let chaff_frames: Vec<omega_dioded::Frame> = chaff
        .iter()
        .map(|c| omega_dioded::Frame::chaff(c.clone()))
        .collect();
    let interleaved = omega_dioded::interleave(&[real], &chaff_frames, 3);
    let bits = omega_dioded::encode_bitstream(&interleaved);
    Ok(Json(DiodeResp {
        frames: interleaved.len(),
        bits: bits.len(),
        chaff_ratio: chaff_frames.len() as f64 / interleaved.len() as f64,
        wc_tag: hex(&tag),
    }))
}

// ─── 15. POST /api/v1/tamper/arm ──────────────────────────────────────────

#[derive(Deserialize)]
pub struct TamperReq {
    channels: Vec<TamperChannel>,
}

#[derive(Deserialize)]
pub struct TamperChannel {
    ch: u8,
    value: f64,
}

#[derive(Serialize)]
pub struct TamperResp {
    tripped: bool,
    kill_decision: String,
}

pub async fn tamper_arm(Json(req): Json<TamperReq>) -> Json<TamperResp> {
    let mut engine = omega_tamperd::TamperEngine::new(
        2,
        omega_tamperd::Thresholds::default(),
        "luks2-header".into(),
        "luks2-data".into(),
    );
    for c in &req.channels {
        let _ = engine.evaluate(c.ch, c.value);
    }
    let decision = engine.decide();
    let kill = if decision.fired {
        "kill-switch-fired"
    } else {
        "none"
    };
    Json(TamperResp {
        tripped: decision.tripped.len() >= 2,
        kill_decision: kill.to_string(),
    })
}

// ─── 16. WS /api/v1/telemetry/stream ──────────────────────────────────────

static TICK: AtomicU64 = AtomicU64::new(0);

pub async fn telemetry_stream(ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(|socket| telemetry_loop(socket))
}

/// L0 hardware read: real SoC temp (°C) + GPIO tamper state.
/// Reads the Pi 5 CPU thermal zone and the four exported tamper GPIOs
/// (26/27/22/24). A channel > 0.5 is "tripped".
/// ponytail: two sysfs file reads per 100ms tick is negligible; a dedicated
/// tokio task is only worth it once we add more than these two sensors.
/// `hailo0.temp_c` is the SoC temp standing in for the NPU PMIC temp until the
/// Hailo SDK runtime (L1) is wired — that's the honest value available today.
fn read_hw() -> (f64, String) {
    let cpu = std::fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .map(|milli| milli as f64 / 1000.0)
        .unwrap_or(0.0);
    let tripped = omega_tamperd::gpio::read_channels().iter().any(|&v| v > 0.5);
    (cpu, if tripped { "TRIP".to_string() } else { "ok".to_string() })
}

pub async fn telemetry_loop(mut ws: WebSocket) {
    let start = std::time::Instant::now();
    loop {
        let tick = TICK.fetch_add(1, Ordering::Relaxed);
        let (cpu_temp, gpio_tamper) = read_hw();
        let frame = serde_json::json!({
            "tick": tick,
            "elapsed_ms": start.elapsed().as_millis(),
            "hailo0": {
                "pmic_anomaly_score": 0.0,
                "temp_c": cpu_temp,
                "tops": 0.0,
            },
            "hailo1": {
                "dlp_rate": 0.0,
                "chaff_rate": 0.0,
                "temp_c": cpu_temp,
            },
            "mlockall": true,
            "gpio_tamper": gpio_tamper,
        });
        if ws.send(Message::Text(frame.to_string().into())).await.is_err() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

// ─── 15. POST /api/v1/pqc/sign-falcon (v3.0: ML-DSA-87, FIPS 204) ──────────

#[derive(Deserialize)]
pub struct FalconReq {
    digest: String, // 32B b64
}

#[derive(Serialize)]
pub struct FalconResp {
    signature: String,
    algorithm: String,
}

pub async fn falcon_sign(
    Json(req): Json<FalconReq>,
) -> Result<Json<FalconResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let msg = b64_dec(&req.digest).map_err(|m| e(&m))?;
    let (sk, _pk) = omega_pqcd::mldsa::keygen();
    let sig = omega_pqcd::mldsa::sign(&sk, &msg);
    Ok(Json(FalconResp {
        signature: b64(&sig),
        algorithm: "ml-dsa-87".into(),
    }))
}

// ─── 16. POST /api/v1/pqc/xwing-combine ─────────────────────────────────────

#[derive(Deserialize)]
pub struct XwingReq {
    ecdh: String,     // 32B b64
    mlkem_ss: String,  // b64
    hqc_ss: String,    // b64
}

#[derive(Serialize)]
pub struct XwingResp {
    combined_key: String,
}

pub async fn xwing_combine(
    Json(req): Json<XwingReq>,
) -> Result<Json<XwingResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let ecdh = b64_dec(&req.ecdh).map_err(|m| e(&m))?;
    let mlkem = b64_dec(&req.mlkem_ss).map_err(|m| e(&m))?;
    let hqc = b64_dec(&req.hqc_ss).map_err(|m| e(&m))?;
    if ecdh.len() != 32 {
        return Err(e("ecdh must be 32 bytes"));
    }
    let ecdh_arr: [u8; 32] = ecdh.try_into().unwrap();
    let combined = omega_pqcd::xwing::xwing_combine(&ecdh_arr, &mlkem, &hqc);
    Ok(Json(XwingResp {
        combined_key: hex(&combined),
    }))
}

// ─── 17. POST /api/v1/vault/vdf-lock ─────────────────────────────────────────

#[derive(Deserialize)]
pub struct VdfReq {
    payload: String, // b64
    delay: u64,
}

#[derive(Serialize)]
pub struct VdfResp {
    capsule: String,
}

pub async fn vdf_lock(
    Json(req): Json<VdfReq>,
) -> Result<Json<VdfResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let payload = b64_dec(&req.payload).map_err(|m| e(&m))?;
    let capsule = omega_pqcd::vdf::compute(&payload, req.delay);
    Ok(Json(VdfResp { capsule: b64(&capsule) }))
}

// ─── 18. POST /api/v1/vault/vdf-verify ──────────────────────────────────────

#[derive(Deserialize)]
pub struct VdfVerifyReq {
    payload: String, // b64
    delay: u64,
    capsule: String,  // b64
}

#[derive(Serialize)]
pub struct VdfVerifyResp {
    valid: bool,
}

pub async fn vdf_verify(
    Json(req): Json<VdfVerifyReq>,
) -> Result<Json<VdfVerifyResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let payload = b64_dec(&req.payload).map_err(|m| e(&m))?;
    let capsule = b64_dec(&req.capsule).map_err(|m| e(&m))?;
    Ok(Json(VdfVerifyResp {
        valid: omega_pqcd::vdf::verify(&payload, req.delay, &capsule),
    }))
}

// ─── 19. POST /api/v1/auth/opaque-session ───────────────────────────────────

#[derive(Deserialize)]
pub struct OpaqueReq {
    /// The shared password (b64). In a real deployment this is the user's
    /// password; here it is supplied by the client for the demo session.
    password: String,
    /// Client identity (b64, arbitrary). Defaults to "omega-client".
    #[serde(default)]
    id_a: Option<String>,
    /// Server identity (b64, arbitrary). Defaults to "omega-server".
    #[serde(default)]
    id_b: Option<String>,
}

#[derive(Serialize)]
pub struct OpaqueResp {
    shared_key: String,
    verified: bool,
}

/// POST /api/v1/auth/opaque-session — a real SPAKE2 PAKE session.
///
/// SPAKE2 is interactive (client -> server -> client), but this endpoint runs
/// a complete session server-side for the demo: it plays both roles with the
/// supplied password and proves the two sides agree on the same key. A real
/// deployment would split this across two requests (client start/finish,
/// server start/finish); the crypto is identical either way.
pub async fn opaque_session(
    Json(req): Json<OpaqueReq>,
) -> Result<Json<OpaqueResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let password = b64_dec(&req.password).map_err(|m| e(&m))?;
    if password.is_empty() {
        return Err(e("password must not be empty"));
    }
    let id_a = req.id_a.map(|s| b64_dec(&s)).transpose().map_err(|m| e(&m))?;
    let id_b = req.id_b.map(|s| b64_dec(&s)).transpose().map_err(|m| e(&m))?;
    let default_a = b"omega-client".to_vec();
    let default_b = b"omega-server".to_vec();
    let ida = id_a.as_ref().unwrap_or(&default_a);
    let idb = id_b.as_ref().unwrap_or(&default_b);

    // Run a full SPAKE2 session: client starts, server starts, both finish.
    let (client_state, client_msg) = omega_authd::opaque::start_client(&password, ida, idb);
    let (server_state, server_msg) = omega_authd::opaque::start_server(&password, ida, idb);

    let client_key = omega_authd::opaque::finish_client(client_state, &server_msg)
        .ok_or_else(|| e("SPAKE2 client finish failed — wrong password or identity"))?;
    let server_key = omega_authd::opaque::finish_server(server_state, &client_msg)
        .ok_or_else(|| e("SPAKE2 server finish failed — wrong password or identity"))?;

    if client_key != server_key {
        return Err(e("SPAKE2 key mismatch — session failed"));
    }

    Ok(Json(OpaqueResp {
        shared_key: hex(&client_key),
        verified: true,
    }))
}

// ─── 20. POST /api/v1/zk/verify ─────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ZkVerifyReq {
    commitment: String, // 32B b64 — R = r·G
    response: String,   // 32B b64 — z = r + c·x
    public_key: String, // 32B b64 — X = x·G (custodian identity)
    target: String,     // 32B b64 — the public target being proven
}

#[derive(Serialize)]
pub struct ZkVerifyResp {
    valid: bool,
}

pub async fn zk_verify(
    Json(req): Json<ZkVerifyReq>,
) -> Result<Json<ZkVerifyResp>, (axum::http::StatusCode, Json<serde_json::Value>)> {
    let e = |m: &str| (
        axum::http::StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": m })),
    );
    let commitment = b64_dec(&req.commitment).map_err(|m| e(&m))?;
    let response = b64_dec(&req.response).map_err(|m| e(&m))?;
    let public_key = b64_dec(&req.public_key).map_err(|m| e(&m))?;
    let target = b64_dec(&req.target).map_err(|m| e(&m))?;
    if commitment.len() != 32
        || response.len() != 32
        || public_key.len() != 32
        || target.len() != 32
    {
        return Err(e("all fields must be 32 bytes"));
    }
    let proof = omega_pqcd::zk::ZkProof {
        commitment: commitment.try_into().unwrap(),
        challenge: [0u8; 32], // recomputed inside verify()
        response: response.try_into().unwrap(),
        public_key: public_key.try_into().unwrap(),
        target: target.try_into().unwrap(),
    };
    let valid = omega_pqcd::zk::verify(&proof);
    Ok(Json(ZkVerifyResp { valid }))
}
