//! omega-hailod UDS server: NPU #1 PMIC side-channel + NPU #2 DLP/chaff.
//!
//! Frame types:
//!   0x00 = PING
//!   0x01 = PMIC_SCORE  [2B n BE][n*4 f32 LE samples] → [4B f32 score][1B anomaly]
//!   0x02 = DLP_SCAN    [2B n BE][n*4 f32 LE payload] → [1B verdict]
//!   0x03 = CHAFF       [1B count]                     → [1B count][count]frames
//!
//! Dev server: DLP key fingerprints are empty (high-entropy check only). In
//! production the registered key fingerprints ride in from omega-vaultd.

use omega_hailod::{chaff_batch, Dlp, PmicCnn};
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
const FT_PMIC_SCORE: u16 = 0x01;
const FT_DLP_SCAN: u16 = 0x02;
const FT_CHAFF: u16 = 0x03;

/// Decode `[2B n BE][n*4 f32 LE]` into `n` f32 samples.
fn samples(payload: &[u8]) -> Vec<f32> {
    let n = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut out = Vec::with_capacity(n);
    let mut i = 2;
    while i + 4 <= payload.len() && out.len() < n {
        out.push(f32::from_le_bytes(payload[i..i + 4].try_into().unwrap()));
        i += 4;
    }
    out
}

fn handle_conn(mut stream: UnixStream) -> std::io::Result<()> {
    let keys = Keys::from_secret(&DEV_SECRET);
    let pmic = PmicCnn::new(0.5);
    let dlp = Dlp::new(Vec::new()); // ponytail: no key fingerprints in dev; vaultd feeds them in prod

    loop {
        let frame = match frame::decode(&mut stream, &keys) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let reply = match frame.typ {
            FT_PING => frame::encode(&keys, FT_PING, &ZERO_CAP, b"pong")?,
            FT_PMIC_SCORE => {
                let s: Vec<f64> = samples(&frame.payload).into_iter().map(f64::from).collect();
                let score = pmic.score(&s);
                let mut p = score.to_le_bytes().to_vec();
                p.push(pmic.is_anomaly(&s) as u8);
                frame::encode(&keys, FT_PMIC_SCORE, &ZERO_CAP, &p)?
            }
            FT_DLP_SCAN => {
                let s = samples(&frame.payload);
                // DLP operates on bytes; interpret the f32 sample bytes as the payload.
                let bytes: Vec<u8> = s.iter().flat_map(|x| x.to_le_bytes()).collect();
                let verdict = dlp.scan(&bytes);
                let v = match verdict {
                    omega_hailod::DlpVerdict::Clear => 0u8,
                    omega_hailod::DlpVerdict::KeyLeak => 1,
                    omega_hailod::DlpVerdict::HighEntropy => 2,
                };
                frame::encode(&keys, FT_DLP_SCAN, &ZERO_CAP, &[v])?
            }
            FT_CHAFF => {
                let count = frame.payload.first().copied().unwrap_or(4);
                let mut rng = rand::rngs::OsRng;
                let batch = chaff_batch(count as usize, &mut rng);
                let mut p = vec![batch.len() as u8];
                for f in &batch {
                    p.extend_from_slice(&(f.len() as u16).to_le_bytes());
                    p.extend_from_slice(f);
                }
                frame::encode(&keys, FT_CHAFF, &ZERO_CAP, &p)?
            }
            _ => frame::encode(&keys, frame.typ, &ZERO_CAP, &[])?,
        };
        stream.write_all(&reply)?;
    }
}

fn main() -> std::io::Result<()> {
    mem::pin_memory()?; // Layer 2: lock NPU weights + chaff frames into RAM
    let sock = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/run/omega/hailod.sock".to_string());
    if let Some(p) = std::path::Path::new(&sock).parent() {
        std::fs::create_dir_all(p).ok();
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    println!("omega-hailod listening on {sock}");
    for stream in listener.incoming() {
        let stream = stream?;
        let _ = std::thread::spawn(move || handle_conn(stream));
    }
    Ok(())
}
