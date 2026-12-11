//! omega-dioded UDS server: one-way optical diode framing on GPIO 14 TX.
//!
//! Frame types:
//!   0x00 = PING
//!   0x01 = ENCODE  [frames] → bitstream bytes
//!   0x02 = DECODE  [bits]  → frames + crc_fail
//!   0x03 = INTERLEAVE
//!
//! Dev server: the bitstream is the canonical on-the-wire object. The GPIO-14
//! TX driver (sysfs gpiochip, aarch64-only) is a marked integration point — at
//! deploy it clocks out `encode_bitstream(...)` at the configured bit rate.

use omega_dioded::{decode_bitstream, encode_bitstream, interleave, Frame};
use omega_proto::frame::{self, Keys, ZERO_CAP};
use omega_proto::mem;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};

const DEV_SECRET: [u8; 64] =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
     17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
     33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
     49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64];

const FT_PING: u16 = 0x00;
const FT_ENCODE: u16 = 0x01;
const FT_DECODE: u16 = 0x02;
const FT_INTERLEAVE: u16 = 0x03;

/// Parse a `[1B typ][1B chaff][2B len BE][len payload]` run of frames.
fn parse_frames(payload: &[u8]) -> Vec<Frame> {
    let mut frames = Vec::new();
    let mut i = 0usize;
    while i + 4 <= payload.len() {
        let typ = payload[i];
        let chaff = payload[i + 1] != 0;
        let len = u16::from_be_bytes([payload[i + 2], payload[i + 3]]) as usize;
        i += 4;
        if i + len > payload.len() {
            break;
        }
        let f = Frame {
            typ,
            chaff,
            payload: payload[i..i + len].to_vec(),
        };
        i += len;
        frames.push(f);
    }
    frames
}

fn frame_to_wire_bytes(f: &Frame) -> Vec<u8> {
    let mut p = vec![f.typ, f.chaff as u8];
    p.extend_from_slice(&(f.payload.len() as u16).to_be_bytes());
    p.extend_from_slice(&f.payload);
    p
}

fn handle_conn(mut stream: UnixStream) -> std::io::Result<()> {
    let keys = Keys::from_secret(&DEV_SECRET);
    loop {
        let frame = match frame::decode(&mut stream, &keys) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let reply = match frame.typ {
            FT_PING => frame::encode(&keys, FT_PING, &ZERO_CAP, b"pong")?,
            FT_ENCODE => {
                let frames = parse_frames(&frame.payload);
                let bits = encode_bitstream(&frames);
                let mut p = (bits.len() as u32).to_be_bytes().to_vec();
                let mut j = 0usize;
                while j < bits.len() {
                    let mut byte = 0u8;
                    for k in 0..8 {
                        byte = (byte << 1) | (bits[j + k] as u8);
                    }
                    p.push(byte);
                    j += 8;
                }
                frame::encode(&keys, FT_ENCODE, &ZERO_CAP, &p)?
            }
            FT_DECODE => {
                // Payload: packed bits, MSB-first. Re-expand to a bit vector.
                let bits: Vec<bool> = frame
                    .payload
                    .iter()
                    .flat_map(|b| (0..8).map(move |k| (b >> k) & 1 == 1))
                    .collect();
                let (frames, fail) = decode_bitstream(&bits);
                let mut p = (fail as u32).to_be_bytes().to_vec();
                p.push(frames.len() as u8);
                for f in &frames {
                    p.extend_from_slice(&frame_to_wire_bytes(f));
                }
                frame::encode(&keys, FT_DECODE, &ZERO_CAP, &p)?
            }
            FT_INTERLEAVE => {
                // Payload: [1B ratio][real frames...][chaff frames...]
                // ponytail: simple convention — first half real, second half chaff.
                let ratio = frame.payload.first().copied().unwrap_or(1);
                let rest = &frame.payload[1..];
                let mid = rest.len() / 2;
                let real = parse_frames(&rest[..mid]);
                let chaff = parse_frames(&rest[mid..]);
                let stream = interleave(&real, &chaff, ratio as usize);
                let mut p = vec![stream.len() as u8];
                for f in &stream {
                    p.extend_from_slice(&frame_to_wire_bytes(f));
                }
                frame::encode(&keys, FT_INTERLEAVE, &ZERO_CAP, &p)?
            }
            _ => frame::encode(&keys, frame.typ, &ZERO_CAP, &[])?,
        };
        stream.write_all(&reply)?;
    }
}

fn main() -> std::io::Result<()> {
    mem::pin_memory()?; // Layer 2: lock diode framing keys into RAM
    let sock = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/run/omega/dioded.sock".to_string());
    if let Some(p) = std::path::Path::new(&sock).parent() {
        std::fs::create_dir_all(p).ok();
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    println!("omega-dioded listening on {sock}");
    for stream in listener.incoming() {
        let stream = stream?;
        let _ = std::thread::spawn(move || handle_conn(stream));
    }
    Ok(())
}
