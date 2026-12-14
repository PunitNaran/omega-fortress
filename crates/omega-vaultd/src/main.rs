//! omega-vaultd UDS server: OTP seal/open, Shamir split/reconstruct, shred.
//!
//! Frame types (OMG3 frames, same IPC secret as the other daemons):
//!   0x00 = PING
//!   0x01 = SEAL        [msg]                    → [pad][ct]
//!   0x02 = OPEN        [ct][pad]                → [pt]
//!   0x03 = SPLIT       [secret][n u8][t u8]     → [count u16 LE][blob...]
//!   0x04 = RECONSTRUCT [t u8][k u16 LE][blob...]→ [msg]
//!   0x05 = SHRED       [path NUL-terminated]    → [1B ok] + message
//!
//! Variable-length blobs are `[u32 LE len][bytes]`. The daemon holds no
//! long-lived master key: pads are drawn fresh per SEAL from the entropy
//! harvester and returned to the caller (who must destroy them); shares are
//! returned and forgotten. `mem::pin_memory` keeps everything mlock'd.

use omega_proto::frame::{self, Keys, ZERO_CAP};
use omega_proto::mem;
use omega_vaultd::{share_from_bytes, share_to_bytes, shamir, shred};
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};

const FT_PING: u16 = 0x00;
const FT_SEAL: u16 = 0x01;
const FT_OPEN: u16 = 0x02;
const FT_SPLIT: u16 = 0x03;
const FT_RECONSTRUCT: u16 = 0x04;
const FT_SHRED: u16 = 0x05;

/// Read one `[u32 LE len][bytes]` blob at `*off`; advance past it.
/// `None` if truncated.
fn take_blob(buf: &[u8], off: &mut usize) -> Option<Vec<u8>> {
    let len = u32::from_le_bytes(buf.get(*off..*off + 4)?.try_into().ok()?) as usize;
    let start = *off + 4;
    let end = start + len;
    let v = buf.get(start..end)?.to_vec();
    *off = end;
    Some(v)
}

fn handle_conn(mut stream: UnixStream) -> std::io::Result<()> {
    let secret = omega_proto::frame::shared_ipc_secret();
    let keys = Keys::from_secret(&secret);
    loop {
        let frame = match frame::decode(&mut stream, &keys) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let reply = match frame.typ {
            FT_PING => frame::encode(&keys, FT_PING, &ZERO_CAP, b"pong")?,
            FT_SEAL => {
                // Fresh pad per message (one-time: never reused), drawn from
                // the conditioned harvester. The pad rides back to the caller
                // (length-prefixed), who must destroy it after OPEN.
                let msg = &frame.payload[..];
                let pad = omega_entropyd::harvest_raw(msg.len());
                let ct = omega_vaultd::otp::xor(&pad, msg);
                let mut out = Vec::with_capacity(8 + pad.len() + ct.len());
                out.extend_from_slice(&(pad.len() as u32).to_le_bytes());
                out.extend_from_slice(&pad);
                out.extend_from_slice(&(ct.len() as u32).to_le_bytes());
                out.extend_from_slice(&ct);
                frame::encode(&keys, FT_SEAL, &ZERO_CAP, &out)?
            }
            FT_OPEN => {
                // Payload: [pad blob][ct blob] — the caller supplies both (the
                // pad came from SEAL). XOR is its own inverse.
                let mut off = 0;
                let Some(pad) = take_blob(&frame.payload, &mut off) else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "OPEN: missing pad blob",
                    ));
                };
                let Some(ct) = take_blob(&frame.payload, &mut off) else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "OPEN: missing ciphertext blob",
                    ));
                };
                if pad.len() != ct.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "OPEN: pad and ciphertext length mismatch",
                    ));
                }
                let pt = omega_vaultd::otp::decrypt(&ct, &pad);
                frame::encode(&keys, FT_OPEN, &ZERO_CAP, &pt)?
            }
            FT_SPLIT => {
                // Payload: [secret][n u8][t u8]
                if frame.payload.len() < 2 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "SPLIT payload too short",
                    ));
                }
                let n = *frame.payload.last().unwrap() as usize;
                let t = *frame.payload.get(frame.payload.len() - 2).unwrap() as usize;
                let secret = &frame.payload[..frame.payload.len() - 2];
                if !(1..=16).contains(&t) || !(t..=64).contains(&n) || secret.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "SPLIT: need 1<=t<=n<=64 and a non-empty secret",
                    ));
                }
                let mut rng = || {
                    let mut b = [0u8; 8];
                    getrandom::getrandom(&mut b).expect("getrandom");
                    u64::from_le_bytes(b)
                };
                let shares = omega_vaultd::shamir::split(secret, n, t, &mut rng);
                let mut out = Vec::new();
                out.extend_from_slice(&(shares.len() as u16).to_le_bytes());
                for s in &shares {
                    let blob = share_to_bytes(s);
                    out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
                    out.extend_from_slice(&blob);
                }
                frame::encode(&keys, FT_SPLIT, &ZERO_CAP, &out)?
            }
            FT_RECONSTRUCT => {
                // Payload: [t u8][count u16 LE][blob...]
                if frame.payload.len() < 3 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "RECONSTRUCT payload too short",
                    ));
                }
                let t = frame.payload[0] as usize;
                let count = u16::from_le_bytes([frame.payload[1], frame.payload[2]]) as usize;
                let mut off = 3;
                let mut shares = Vec::with_capacity(count);
                for _ in 0..count {
                    let Some(blob) = take_blob(&frame.payload, &mut off) else {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "RECONSTRUCT: truncated share blob",
                        ));
                    };
                    let Some(s) = share_from_bytes(&blob) else {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "RECONSTRUCT: malformed share",
                        ));
                    };
                    shares.push(s);
                }
                if t == 0 || t > shares.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "RECONSTRUCT: t out of range",
                    ));
                }
                let refs: Vec<&shamir::Share> = shares.iter().take(t).collect();
                let msg = shamir::reconstruct(&refs, t);
                frame::encode(&keys, FT_RECONSTRUCT, &ZERO_CAP, &msg)?
            }
            FT_SHRED => {
                // Payload: path (NUL-terminated). Shred the file, then truncate.
                let end = frame.payload.iter().position(|&b| b == 0).unwrap_or(frame.payload.len());
                let path = String::from_utf8_lossy(&frame.payload[..end]).to_string();
                match std::fs::metadata(&path) {
                    Ok(md) => {
                        shred::shred_file(std::path::Path::new(&path), md.len())?;
                        std::fs::remove_file(&path)?;
                        let mut out = vec![1u8];
                        out.extend_from_slice(b"shredded");
                        frame::encode(&keys, FT_SHRED, &ZERO_CAP, &out)?
                    }
                    Err(_) => {
                        let mut out = vec![0u8];
                        out.extend_from_slice(b"no such file");
                        frame::encode(&keys, FT_SHRED, &ZERO_CAP, &out)?
                    }
                }
            }
            _ => frame::encode(&keys, frame.typ, &ZERO_CAP, &[])?,
        };
        stream.write_all(&reply)?;
    }
}

fn main() -> std::io::Result<()> {
    mem::pin_memory()?; // Layer 2: lock all pages into RAM before binding the UDS
    let sock = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/run/omega/vaultd.sock".to_string());
    if let Some(p) = std::path::Path::new(&sock).parent() {
        std::fs::create_dir_all(p).ok();
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    println!("omega-vaultd listening on {sock}");
    for stream in listener.incoming() {
        let stream = stream?;
        let _ = std::thread::spawn(move || handle_conn(stream));
    }
    Ok(())
}