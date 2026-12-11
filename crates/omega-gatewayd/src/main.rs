//! omega-gatewayd — Tailscale-bound HTTP/WS gateway for the Pi 5 Omega vault.
//!
//! Binds to `tailscale0:8443` (or `127.0.0.1:8443` for local dev).
//! Each route calls the corresponding daemon crate in-process. In production
//! the daemons are separate processes behind UDS; swap the in-process calls
//! for `omega-proto` frame I/O when that topology goes live.
//!
//! 15 endpoints per the OMEGA-FORTRESS spec.

use std::net::SocketAddr;

use axum::{
    routing::{get, post},
    Router,
};

mod routes;

/// Shared app state. `recipient_keys` is generated once at boot and reused
/// across KEM handshakes (the gateway is the "recipient" in the spec).
#[derive(Clone)]
struct App {
    recipient_keys: std::sync::Arc<omega_pqcd::kem::RecipientKeys>,
    lamport_key: omega_pqcd::lamport::LamportKey,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "omega_gatewayd=info".into()),
        )
        .init();

    // L0: GPIO reading is handled by omega_tamperd::gpio::read_channels()
    // which shells out to `gpioget` (libgpiod). No export step needed —
    // libgpiod reads directly from the kernel GPIO char device.

    let recipient_keys = std::sync::Arc::new(omega_pqcd::kem::RecipientKeys::new());

    let seeds: [[u8; 32]; omega_pqcd::lamport::CHAINS] = std::array::from_fn(|i| {
        let mut b = [0u8; 32];
        b[0] = i as u8;
        b
    });
    let lamport_key = omega_pqcd::lamport::keygen(&seeds);

    let app = App {
        recipient_keys,
        lamport_key,
    };

    let addr: SocketAddr = std::env::var("OMEGA_GW_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8443".into())
        .parse()
        .expect("OMEGA_GW_ADDR must be host:port");

    let router = Router::new()
        // ── Auth ──
        .route("/api/v1/auth/session", post(routes::auth_session))
        .route("/api/v1/auth/derive-kdf", post(routes::derive_kdf))
        .route("/api/v1/auth/unlock-vault", post(routes::unlock_vault))
        // ── Entropy ──
        .route("/api/v1/entropy/draw", post(routes::entropy_draw))
        .route("/api/v1/quantum/verify-link", post(routes::quantum_verify))
        // ── Vault: OTP + Shamir ──
        .route("/api/v1/vault/otp-encrypt", post(routes::otp_encrypt))
        .route("/api/v1/vault/otp-decrypt", post(routes::otp_decrypt))
        .route("/api/v1/vault/shamir-split", post(routes::shamir_split))
        .route("/api/v1/vault/wcmac", post(routes::wcmac))
        // ── PQC: KEM + cascade + signatures ──
        .route("/api/v1/pqc/kem-handshake", post(routes::kem_handshake))
        .route("/api/v1/pqc/cascade-seal", post(routes::cascade_seal))
        .route("/api/v1/pqc/sign", post(routes::pq_sign))
        .route("/api/v1/pqc/sign-lamport", post(routes::lamport_sign))
        // ── PQC: FALCON + X-Wing + VDF + ZK ──
        .route("/api/v1/pqc/sign-falcon", post(routes::falcon_sign))
        .route("/api/v1/pqc/xwing-combine", post(routes::xwing_combine))
        .route("/api/v1/vault/vdf-lock", post(routes::vdf_lock))
        .route("/api/v1/vault/vdf-verify", post(routes::vdf_verify))
        .route("/api/v1/auth/opaque-session", post(routes::opaque_session))
        .route("/api/v1/zk/verify", post(routes::zk_verify))
        // ── Hardware: diode + tamper ──
        .route("/api/v1/diode/transmit", post(routes::diode_transmit))
        .route("/api/v1/tamper/arm", post(routes::tamper_arm))
        // ── Telemetry (WebSocket) ──
        .route("/api/v1/telemetry/stream", get(routes::telemetry_stream))
        // ── Health ──
        .route("/healthz", get(|| async { "ok" }))
        .layer(tower_http::cors::CorsLayer::new())
        .with_state(app);

    tracing::info!(%addr, "omega-gatewayd listening");
    axum::serve(
        tokio::net::TcpListener::bind(addr).await.unwrap(),
        router,
    )
    .await
    .unwrap();
}
