//! omega-pqcd UDS server.
//!
//! Frame types (all payloads length-prefixed as noted):
//!   0x00 = PING
//!   0x01 = SLH_SIGN      [1B n][n]msg          → [1B l][l]sig
//!   0x02 = SLH_VERIFY    [1B n][n]msg[1B l][l]sig → [1B ok]
//!   0x03 = LAMPORT_SIGN  [1B n][n]msg          → [1B l][l]sig
//!   0x04 = LAMPORT_VERIFY [1B n][n]msg[1B l][l]sig → [1B ok]
//!   0x05 = KEM_ENCAP     []                     → [32]ss ++ [l]ct
//!   0x06 = KEM_DECAP     [32]xpk[1B l][l]ct    → [32]ss
//!   0x07 = AEAD_ENC      [1B n][n]pt ++ aad    → [1B l][l]blob
//!   0x08 = AEAD_DEC      [1B n][n]blob ++ aad  → [1B l][l]pt
//!
//! Stateless worker: fresh SLH-DSA / Lamport / KEM keypairs per connection.
//! In the full deployment the root keys live in omega-vaultd and ride in the
//! frame; this dev server generates its own.

use omega_pqcd::{aead, kem, lamport, slh};
use omega_proto::frame::{self, Keys, ZERO_CAP};
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};

const DEV_SECRET: [u8; 64] =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
     17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
     33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
     49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64];

const FT_PING: u16 = 0x00;
const FT_SLH_SIGN: u16 = 0x01;
const FT_SLH_VERIFY: u16 = 0x02;
const FT_LAMPORT_SIGN: u16 = 0x03;
const FT_LAMPORT_VERIFY: u16 = 0x04;
const FT_KEM_ENCAP: u16 = 0x05;
const FT_KEM_DECAP: u16 = 0x06;
const FT_AEAD_ENC: u16 = 0x07;
const FT_AEAD_DEC: u16 = 0x08;

fn handle_conn(mut stream: UnixStream) -> std::io::Result<()> {
    let keys = Keys::from_secret(&DEV_SECRET);
    let rng = &mut kem::OsRng10(rand::rngs::OsRng);

    // Fresh key material per connection (stateless worker).
    let (slh_sk, slh_vk) = slh::keygen(rng);
    let mut lamport_seeds = [[0u8; 32]; lamport::CHAINS];
    for (i, s) in lamport_seeds.iter_mut().enumerate() {
        for (j, b) in s.iter_mut().enumerate() {
            *b = ((i * 32 + j) as u64).wrapping_mul(0x9E3779B97F4A7C15) as u8;
        }
    }
    let lamport_key = lamport::keygen(&lamport_seeds);
    let recip = kem::RecipientKeys::new();
    let master: [u8; 32] = [0xAB; 32];

    loop {
        let frame = match frame::decode(&mut stream, &keys) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let reply = match frame.typ {
            FT_PING => frame::encode(&keys, FT_PING, &ZERO_CAP, b"pong")?,

            FT_SLH_SIGN => {
                let msg = &frame.payload[1..];
                let sig = slh::sign(&slh_sk, msg);
                let bytes = sig.to_vec();
                let mut p = vec![bytes.len() as u8];
                p.extend_from_slice(&bytes);
                frame::encode(&keys, FT_SLH_SIGN, &ZERO_CAP, &p)?
            }
            FT_SLH_VERIFY => {
                let (msg, sigbytes) = split_msg_sig(&frame.payload);
                let ok = slh::verify(
                    &slh_vk,
                    msg,
                    &slh::Signature::try_from(sigbytes).unwrap(),
                );
                frame::encode(&keys, FT_SLH_VERIFY, &ZERO_CAP, &[ok as u8])?
            }
            FT_LAMPORT_SIGN => {
                let msg = &frame.payload[1..];
                let h = lamport::hash_msg(msg);
                let sig = lamport::sign(&h, &lamport_key);
                let mut p = vec![sig.len() as u8];
                p.extend_from_slice(&sig);
                frame::encode(&keys, FT_LAMPORT_SIGN, &ZERO_CAP, &p)?
            }
            FT_LAMPORT_VERIFY => {
                let (msg, sigbytes) = split_msg_sig(&frame.payload);
                let h = lamport::hash_msg(msg);
                let sig: [u8; lamport::CHAINS * 32] = sigbytes.try_into().unwrap();
                let ok = lamport::verify(&h, &sig, &lamport_key);
                frame::encode(&keys, FT_LAMPORT_VERIFY, &ZERO_CAP, &[ok as u8])?
            }
            FT_KEM_ENCAP => {
                // payload out: [32]ss ++ [4B wire_len BE] ++ [wire]
                let (ss, out) = kem::encapsulate(&recip);
                let wire = kem::sender_output_bytes(&out);
                let mut p = ss.to_vec();
                p.extend_from_slice(&(wire.len() as u32).to_be_bytes());
                p.extend_from_slice(&wire);
                frame::encode(&keys, FT_KEM_ENCAP, &ZERO_CAP, &p)?
            }
            FT_KEM_DECAP => {
                // payload: [4B wire_len BE] ++ [wire]; ss = [32]
                let wire_len =
                    u32::from_be_bytes(frame.payload[0..4].try_into().unwrap()) as usize;
                let wire = &frame.payload[4..4 + wire_len];
                let ss = kem::decapsulate_bytes(&recip, wire);
                frame::encode(&keys, FT_KEM_DECAP, &ZERO_CAP, &ss)?
            }
            FT_AEAD_ENC => {
                let ptlen = frame.payload[0] as usize;
                let pt = &frame.payload[1..1 + ptlen];
                let aad = &frame.payload[1 + ptlen..];
                let nonce = [0u8; 12];
                let blob = aead::encrypt(&master, &nonce, aad, pt);
                let mut p = vec![blob.len() as u8];
                p.extend_from_slice(&blob);
                frame::encode(&keys, FT_AEAD_ENC, &ZERO_CAP, &p)?
            }
            FT_AEAD_DEC => {
                let blen = frame.payload[0] as usize;
                let blob = &frame.payload[1..1 + blen];
                let aad = &frame.payload[1 + blen..];
                let nonce = [0u8; 12];
                let pt = aead::decrypt(&master, &nonce, aad, blob).unwrap_or_default();
                let mut p = vec![pt.len() as u8];
                p.extend_from_slice(&pt);
                frame::encode(&keys, FT_AEAD_DEC, &ZERO_CAP, &p)?
            }
            _ => frame::encode(&keys, frame.typ, &ZERO_CAP, &[])?,
        };
        stream.write_all(&reply)?;
    }
}

/// Split a `[1B n][n]msg[1B l][l]sig` payload into `(msg, sig)`.
fn split_msg_sig(payload: &[u8]) -> (&[u8], &[u8]) {
    let msglen = payload[0] as usize;
    let msg = &payload[1..1 + msglen];
    let siglen = payload[1 + msglen] as usize;
    let sig = &payload[2 + msglen..2 + msglen + siglen];
    (msg, sig)
}

fn main() -> std::io::Result<()> {
    let sock = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/run/omega/pqcd.sock".to_string());
    if let Some(p) = std::path::Path::new(&sock).parent() {
        std::fs::create_dir_all(p).ok();
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    println!("omega-pqcd listening on {sock}");
    for stream in listener.incoming() {
        let stream = stream?;
        let _ = std::thread::spawn(move || handle_conn(stream));
    }
    Ok(())
}
