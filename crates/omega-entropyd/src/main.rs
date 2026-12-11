//! omega-entropyd UDS server.
//!
//! Listens on /run/omega/entropyd.sock, serves frame type 0x01 = GET_ENTROPY
//! (payload: [1B requested bits / 8] → reply payload: conditioned bytes).

use omega_entropyd::{harvest_raw, sponge_condition, EntropyPool};
use omega_proto::frame::{self, Keys, ZERO_CAP};
use omega_proto::mem;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};

/// Frame types
const FT_GET_ENTROPY: u16 = 0x01;
const FT_PING: u16 = 0x00;

/// The per-connection secret: on a real deployment this is exchanged via
/// authd's capability tokens. Here we use a fixed dev secret (the UDS is
/// local-only, root-readable).
const DEV_SECRET: [u8; 64] =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
     17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
     33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
     49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64];

fn handle_conn(mut stream: UnixStream, pool: &EntropyPool) -> std::io::Result<()> {
    let keys = Keys::from_secret(&DEV_SECRET);
    loop {
        let frame = match frame::decode(&mut stream, &keys) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        match frame.typ {
            FT_PING => {
                let wire = frame::encode(&keys, FT_PING, &ZERO_CAP, b"pong")?;
                stream.write_all(&wire)?;
            }
            FT_GET_ENTROPY => {
                let want = frame.payload.first().copied().unwrap_or(0) as usize;
                let mut raw = harvest_raw((want * 2).max(64));
                // Top up from pool if the pool is bigger than the raw harvest.
                let pool_bytes = pool.take(64);
                raw.extend_from_slice(&pool_bytes);
                let out = sponge_condition(&raw, want.max(1));
                // Reply payload: [1B len] ++ bytes
                let mut payload = vec![out.len() as u8];
                payload.extend_from_slice(&out);
                let wire = frame::encode(&keys, FT_GET_ENTROPY, &ZERO_CAP, &payload)?;
                stream.write_all(&wire)?;
            }
            _ => {
                // Unknown type: reply with an empty frame of the same type.
                let wire = frame::encode(&keys, frame.typ, &ZERO_CAP, &[])?;
                stream.write_all(&wire)?;
            }
        }
    }
}

fn main() -> std::io::Result<()> {
    mem::pin_memory()?; // Layer 2: lock all pages (current + future) into RAM
    let sock = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/run/omega/entropyd.sock".to_string());
    if let Some(p) = std::path::Path::new(&sock).parent() {
        std::fs::create_dir_all(p).ok();
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    println!("omega-entropyd listening on {sock}");
    let pool = std::sync::Arc::new(EntropyPool::new(512));
    // Initial refill
    let raw = harvest_raw(1024);
    pool.refill(&raw);
    for stream in listener.incoming() {
        let stream = stream?;
        let p = std::sync::Arc::clone(&pool);
        let _ = std::thread::spawn(move || handle_conn(stream, &p));
    }
    Ok(())
}
