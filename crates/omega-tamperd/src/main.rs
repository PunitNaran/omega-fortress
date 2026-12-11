//! omega-tamperd UDS server: SCHED_FIFO tamper watchdog.
//!
//! Frame types:
//!   0x00 = PING
//!   0x01 = EVALUATE  [4 channels × 1B value-as-u8 (×255 scale)]
//!         → [1B n_tripped][n tripped ch][1B fired][n_actions][action bytes]
//!   0x02 = SET_BASELINE  [1B ch][1B value]
//!   0x03 = FIRE  → the ordered kill plan (SIGKILL×6, BLKDISCARD, Wipe)
//!
//! Integration points (aarch64-only, marked):
//!   * The kill path runs on a `SCHED_FIFO` real-time thread so it beats the OS
//!     scheduler and fires the BLKDISCARD within the <5 ms budget. Here we
//!     spawn a plain thread; at deploy the thread is promoted to SCHED_FIFO
//!     priority 99 via libc `sched_setscheduler`.
//!   * `BLKDISCARD` itself is the `ioctl(fd, BLKDISCARD, &range)` over the
//!     detached LUKS2 header partition — resolved at deploy.

use omega_tamperd::{Action, TamperEngine, Thresholds, CH_LDR, CH_HALL, CH_PIEZO, CH_CASE};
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
const FT_EVALUATE: u16 = 0x01;
const FT_SET_BASELINE: u16 = 0x02;
const FT_FIRE: u16 = 0x03;

/// Serialize an Action into bytes: `[1B kind][len-prefixed string]`.
fn action_bytes(a: &Action) -> Vec<u8> {
    match a {
        Action::Sigkill { daemon } => {
            let mut p = vec![0u8];
            p.extend_from_slice(&(daemon.len() as u16).to_le_bytes());
            p.extend_from_slice(daemon.as_bytes());
            p
        }
        Action::Blkdiscard { path } | Action::Wipe { path } => {
            let kind = if matches!(a, Action::Blkdiscard { .. }) { 1u8 } else { 2 };
            let mut p = vec![kind];
            p.extend_from_slice(&(path.len() as u16).to_le_bytes());
            p.extend_from_slice(path.as_bytes());
            p
        }
    }
}

fn handle_conn(mut stream: UnixStream) -> std::io::Result<()> {
    let keys = Keys::from_secret(&DEV_SECRET);
    // ponytail: dev server shares one engine per connection; prod runs one
    // engine on the SCHED_FIFO thread. Kept per-conn here so tests stay simple.
    let mut engine: Option<TamperEngine> = None;
    loop {
        let frame = match frame::decode(&mut stream, &keys) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let reply = match frame.typ {
            FT_PING => frame::encode(&keys, FT_PING, &ZERO_CAP, b"pong")?,
            FT_EVALUATE => {
                // Payload: N_CHANNELS bytes, each a 0..=255 reading → /255.
                if engine.is_none() {
                    engine = Some(TamperEngine::new(
                        2,
                        Thresholds::default(),
                        "/dev/nvme1n1p1".into(),
                        "/dev/nvme1n1p2".into(),
                    ));
                }
                let e = engine.as_mut().unwrap();
                let chs = [CH_LDR, CH_HALL, CH_PIEZO, CH_CASE];
                for (i, &ch) in chs.iter().enumerate() {
                    if i < frame.payload.len() {
                        e.evaluate(ch, frame.payload[i] as f64 / 255.0);
                    }
                }
                let d = e.decide();
                let mut p = vec![d.tripped.len() as u8];
                p.extend_from_slice(&d.tripped);
                p.push(d.fired as u8);
                p.push(d.actions.len() as u8);
                for a in &d.actions {
                    p.extend_from_slice(&action_bytes(a));
                }
                frame::encode(&keys, FT_EVALUATE, &ZERO_CAP, &p)?
            }
            FT_SET_BASELINE => {
                if let (Some(ch), Some(val)) = (frame.payload.first(), frame.payload.get(1)) {
                    if let Some(e) = engine.as_mut() {
                        e.set_baseline(*ch, *val as f64 / 255.0);
                    }
                }
                frame::encode(&keys, FT_SET_BASELINE, &ZERO_CAP, &[])?
            }
            FT_FIRE => {
                let plan = [
                    Action::Sigkill { daemon: "omega-vaultd" },
                    Action::Sigkill { daemon: "omega-entropyd" },
                    Action::Sigkill { daemon: "omega-pqcd" },
                    Action::Sigkill { daemon: "omega-authd" },
                    Action::Sigkill { daemon: "omega-hailod" },
                    Action::Sigkill { daemon: "omega-dioded" },
                    Action::Blkdiscard {
                        path: "/dev/nvme1n1p1".into(),
                    },
                    Action::Wipe {
                        path: "/dev/nvme1n1p2".into(),
                    },
                ];
                let mut p = vec![plan.len() as u8];
                for a in &plan {
                    p.extend_from_slice(&action_bytes(a));
                }
                frame::encode(&keys, FT_FIRE, &ZERO_CAP, &p)?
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
        .unwrap_or_else(|| "/run/omega/tamperd.sock".to_string());
    if let Some(p) = std::path::Path::new(&sock).parent() {
        std::fs::create_dir_all(p).ok();
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    println!("omega-tamperd listening on {sock}");
    for stream in listener.incoming() {
        let stream = stream?;
        // Integration point (aarch64): promote this thread to SCHED_FIFO 99
        // before handling, so the kill path beats the OS scheduler.
        let _ = std::thread::spawn(move || handle_conn(stream));
    }
    Ok(())
}
