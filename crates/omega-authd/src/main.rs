//! omega-authd UDS server: passphrase login → capability token issue/verify.
//!
//! Frame types (all payloads length-prefixed):
//!   0x00 = PING
//!   0x01 = LOGIN      [1B n][n]passphrase         → [1B ok]
//!   0x02 = ISSUE      [1B c][c]capability[8B exp] → [1B len][len]token
//!   0x03 = VERIFY      [1B c][c]capability[8B now][1B len][len]token → [1B ok]
//!
//! Dev server: the credential store is initialised once at boot with a fixed
//! development passphrase (never from disk). In production the passphrase is
//! injected via a sealed boot parameter and the pepper is re-drawn per boot.

use omega_authd::CredentialStore;
use omega_proto::frame::{self, Keys, ZERO_CAP};
use omega_proto::mem;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};

const DEV_SECRET: [u8; 64] =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
     17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
     33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
     49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64];

/// Development passphrase (replaced by a sealed boot parameter in production).
const DEV_PASSPHRASE: &[u8] = b"omega-dev-operator-passphrase-2026";

const FT_PING: u16 = 0x00;
const FT_LOGIN: u16 = 0x01;
const FT_ISSUE: u16 = 0x02;
const FT_VERIFY: u16 = 0x03;

fn handle_conn(mut stream: UnixStream) -> std::io::Result<()> {
    let keys = Keys::from_secret(&DEV_SECRET);
    // Auth state is per-connection: login once, then issue/verify tokens.
    let mut authenticated = false;
    // Init the credential store once per connection (cheap: one scrypt at boot
    // would be better, but per-connection keeps the dev server stateless).
    let store = CredentialStore::init(DEV_PASSPHRASE);

    loop {
        let frame = match frame::decode(&mut stream, &keys) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let reply = match frame.typ {
            FT_PING => frame::encode(&keys, FT_PING, &ZERO_CAP, b"pong")?,
            FT_LOGIN => {
                let pass = &frame.payload[1..];
                authenticated = store.verify_passphrase(pass);
                frame::encode(&keys, FT_LOGIN, &ZERO_CAP, &[authenticated as u8])?
            }
            FT_ISSUE if authenticated => {
                // [1B c][c]capability [8B expiry BE]
                let clen = frame.payload[0] as usize;
                let cap = std::str::from_utf8(&frame.payload[1..1 + clen]).unwrap_or("");
                let exp = u64::from_be_bytes(frame.payload[1 + clen..1 + clen + 8].try_into().unwrap());
                let tok = store.issue_token(cap, exp);
                let mut p = vec![tok.len() as u8];
                p.extend_from_slice(&tok);
                frame::encode(&keys, FT_ISSUE, &ZERO_CAP, &p)?
            }
            FT_VERIFY if authenticated => {
                // [1B c][c]capability [8B now BE] [1B tlen][tlen]token
                let clen = frame.payload[0] as usize;
                let cap = std::str::from_utf8(&frame.payload[1..1 + clen]).unwrap_or("");
                let now = u64::from_be_bytes(frame.payload[1 + clen..1 + clen + 8].try_into().unwrap());
                let tlen = frame.payload[1 + clen + 8] as usize;
                let tok = frame.payload[2 + clen + 8..2 + clen + 8 + tlen].try_into().unwrap();
                let ok = store.verify_token(&tok, cap, now);
                frame::encode(&keys, FT_VERIFY, &ZERO_CAP, &[ok as u8])?
            }
            _ => frame::encode(&keys, frame.typ, &ZERO_CAP, &[])?,
        };
        stream.write_all(&reply)?;
    }
}

fn main() -> std::io::Result<()> {
    mem::pin_memory()?; // Layer 2: lock all pages into RAM (pepper, KDF, tokens)
    let sock = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/run/omega/authd.sock".to_string());
    if let Some(p) = std::path::Path::new(&sock).parent() {
        std::fs::create_dir_all(p).ok();
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    println!("omega-authd listening on {sock}");
    for stream in listener.incoming() {
        let stream = stream?;
        let _ = std::thread::spawn(move || handle_conn(stream));
    }
    Ok(())
}
