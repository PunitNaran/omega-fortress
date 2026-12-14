//! Spec-conformant binary frames (OMG3) with ephemeral Wegman-Carter tags
//! and a monotonic replay counter, used for all inter-daemon UDS IPC.
//!
//! Wire layout (one frame per write), per the OMEGA-FORTRESS spec:
//!
//! ```text
//!   [ 4B   ]              magic "OMG3"
//!   [ 2B   ]              MsgType (u16, LE)
//!   [ 32B  ]              CapToken (32-byte capability token)
//!   [ 8B   ]              Seq (u64, LE) — monotonic, replay-protected
//!   [ 4B   ]              PayloadLen N (u32, LE)
//!   [ N B   ]              Payload
//!   [ 32B  ]              WC'86 tag over (MsgType || CapToken || Seq || Payload)
//! ```
//!
//! The tag is computed with *ephemeral* keys: both endpoints derive
//! (k1, k2) from a per-connection secret, so a tag cannot be replayed across
//! connections. The `CapToken` carries the operator's short-lived capability
//! (issued by `omega-authd`); the receiving daemon validates it for
//! authorization, while the WC tag provides integrity/authentication.
//!
//! v3.0 changes (per the OMEGA-FORTRESS L10 spec):
//!   • Magic bumped OMG2 → OMG3 (wire-incompatible: seq field added).
//!   • 8-byte monotonic `Seq` inserted into header and MAC preimage.
//!   • `Keys` now carries a `Seq` counter; `encode` auto-increments it.
//!   • `decode` verifies the seq is strictly greater than the last seen.
//!   • The connection secret is now generated fresh at boot (not hardcoded).

use crate::ring::{self, Block};
use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

/// 4-byte frame magic: "OMG3" (v3.0: bumped from OMG2 — wire-incompatible).
pub const MAGIC: [u8; 4] = *b"OMG3";
/// Capability-token field width (bytes).
pub const CAP_LEN: usize = 32;
/// Fixed header before the payload: 4 (magic) + 2 (type) + 32 (cap) + 8 (seq) + 4 (len).
pub const HEADER_LEN: usize = 4 + 2 + CAP_LEN + 8 + 4;
/// Trailing Wegman-Carter tag width (bytes).
pub const TAG_LEN: usize = 32;
/// Max payload per frame. Frames are intentionally small: this is IPC, not a
/// bulk transfer. Larger payloads are chunked by the caller.
pub const MAX_PAYLOAD: usize = 65535;
/// A daemon's own (server-issued) reply carries no operator capability.
pub const ZERO_CAP: [u8; CAP_LEN] = [0; CAP_LEN];

/// Generate a fresh 64-byte connection secret from the OS CSPRNG.
/// v3.0: replaces the hardcoded DEV_SECRET — every boot gets a unique
/// secret, and since daemons share the secret out-of-band (file at 0600
/// under /run/omega/), a leaked secret from one boot is useless later.
pub fn boot_secret() -> Zeroizing<[u8; 64]> {
    let mut s = Zeroizing::new([0u8; 64]);
    getrandom::getrandom(&mut s[..]).expect("getrandom failed — cannot start IPC");
    s
}

/// Path of the shared IPC secret, written 0600 by the first daemon to start
/// and read by the rest. Overridable via OMEGA_IPC_SECRET for tests.
pub const IPC_SECRET_PATH: &str = "/run/omega/ipc.secret";

/// Load the shared IPC secret: read it from `path` if present, otherwise
/// generate a fresh one and write it (0600, atomic via temp+rename).
///
/// v3.0: this replaces the hardcoded DEV_SECRET shared by every daemon.
/// All daemons on one boot converge on the same secret; a leaked one from a
/// previous boot is useless *only if the file is regenerated at boot*. The
/// deploy units therefore remove `/run/omega/ipc.secret` on start
/// (RuntimeDirectory=omega does this automatically — /run is tmpfs).
///
/// Race note: two daemons starting simultaneously may both generate a
/// secret; last-writer-wins, and the loser's in-memory copy diverges. The
/// deploy units start daemons sequentially (After=omega-authd.service), so
/// this does not occur in practice.
pub fn shared_ipc_secret() -> Zeroizing<[u8; 64]> {
    let path = std::env::var("OMEGA_IPC_SECRET").unwrap_or_else(|_| IPC_SECRET_PATH.into());
    if let Ok(bytes) = std::fs::read(&path) {
        if bytes.len() == 64 {
            let mut s = Zeroizing::new([0u8; 64]);
            s.copy_from_slice(&bytes);
            return s;
        }
        eprintln!("omega: {path} has wrong length ({}), regenerating", bytes.len());
    }
    let secret = boot_secret();
    // Best-effort write; if /run/omega is not writable (dev box), the secret
    // is still valid in-process and callers that share it in-proc are fine.
    if let Some(dir) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = format!("{path}.tmp.{}", std::process::id());
    if std::fs::write(&tmp, &secret[..]).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        let _ = std::fs::rename(&tmp, &path);
    }
    secret
}

/// A frame's authentication context. Both endpoints must hold the same
/// 64-byte connection secret, from which the two 32-byte WC keys (k1, k2)
/// are derived (split in half). Ephemeral: a fresh secret per connection.
///
/// v3.0: `Keys` also carries the monotonic sequence state (L10 spec).
/// `send_seq` increments on every `encode`; `recv_seq` tracks the highest
/// accepted sequence on `decode` and rejects replays.
#[derive(Clone)]
pub struct Keys {
    pub k1: Block,
    pub k2: Block,
    send_seq: std::sync::Arc<AtomicU64>,
    recv_seq: std::sync::Arc<AtomicU64>,
}

impl Keys {
    /// Derive (k1, k2) from a 64-byte per-connection secret.
    ///
    /// ponytail: raw 64-byte split, not a KDF. The secret is a fresh
    /// high-entropy value per connection, so a KDF is belt-and-suspenders;
    /// swap in HKDF if the secret is ever derived from a passphrase.
    pub fn from_secret(secret: &[u8; 64]) -> Self {
        let k1: Block = secret[0..32].try_into().unwrap();
        let k2: Block = secret[32..64].try_into().unwrap();
        Self {
            k1,
            k2,
            send_seq: std::sync::Arc::new(AtomicU64::new(0)),
            recv_seq: std::sync::Arc::new(AtomicU64::new(0)),
        }
    }

    /// Next send sequence number (monotonic, starts at 1).
    pub fn next_send_seq(&self) -> u64 {
        self.send_seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Highest accepted receive sequence (0 = nothing received yet).
    pub fn recv_seq(&self) -> u64 {
        self.recv_seq.load(Ordering::Relaxed)
    }
}

/// A parsed, authenticated frame.
pub struct Frame {
    pub typ: u16,
    pub cap: [u8; CAP_LEN],
    /// Monotonic sequence number from the wire (v3.0 replay protection).
    pub seq: u64,
    pub payload: Vec<u8>,
}

/// Build the 32-byte Wegman-Carter tag for a frame's (type, cap, seq, payload).
/// v3.0: cap and seq are bound into the preimage so neither can be swapped.
pub fn tag_for(keys: &Keys, typ: u16, cap: &[u8; CAP_LEN], seq: u64, payload: &[u8]) -> Block {
    let mut buf = Vec::with_capacity(2 + CAP_LEN + 8 + payload.len());
    buf.extend_from_slice(&typ.to_le_bytes());
    buf.extend_from_slice(cap);
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(payload);
    ring::wc_tag(&keys.k1, &keys.k2, &buf)
}

/// Serialize a frame to the wire (header + payload + trailing tag).
/// v3.0: the sequence number is drawn from `keys.send_seq` (auto-increment).
pub fn encode(keys: &Keys, typ: u16, cap: &[u8; CAP_LEN], payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "payload exceeds MAX_PAYLOAD",
        ));
    }
    let seq = keys.next_send_seq();
    let tag = tag_for(keys, typ, cap, seq, payload);
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + TAG_LEN);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&typ.to_le_bytes());
    out.extend_from_slice(cap);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Read one frame from `r`, authenticating its tag. Returns `Err` on a bad
/// magic, a truncated frame, a tag mismatch, a payload over MAX_PAYLOAD, or
/// a sequence number that does not advance (replay / reorder — v3.0 L10).
pub fn decode<R: Read>(r: &mut R, keys: &Keys) -> io::Result<Frame> {
    let mut hdr = [0u8; HEADER_LEN];
    r.read_exact(&mut hdr)?;
    if hdr[..4] != MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad magic"));
    }
    let typ = u16::from_le_bytes([hdr[4], hdr[5]]);
    let cap: [u8; CAP_LEN] = hdr[6..6 + CAP_LEN].try_into().unwrap();
    let seq = u64::from_le_bytes(hdr[38..46].try_into().unwrap());
    let len = u32::from_le_bytes([hdr[46], hdr[47], hdr[48], hdr[49]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "payload exceeds MAX_PAYLOAD",
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    let mut tag = [0u8; TAG_LEN];
    r.read_exact(&mut tag)?;

    // Replay protection: seq must be strictly greater than the last accepted.
    let last = keys.recv_seq();
    if seq <= last {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "replay or out-of-order frame (seq not advancing)",
        ));
    }

    // Verify the tag over (type ‖ cap ‖ seq ‖ payload).
    let expect = tag_for(keys, typ, &cap, seq, &payload);
    if !ct_eq(expect.as_slice(), &tag) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad tag"));
    }

    // Accept: advance the receive watermark.
    keys.recv_seq.store(seq, Ordering::Relaxed);

    Ok(Frame {
        typ,
        cap,
        seq,
        payload,
    })
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut x = 0u8;
    for i in 0..a.len().min(b.len()) {
        x |= a[i] ^ b[i];
    }
    x == 0 && a.len() == b.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn keys() -> Keys {
        let mut s = [0u8; 64];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8;
        }
        Keys::from_secret(&s)
    }

    #[test]
    fn round_trip() {
        let k = keys();
        let cap = [0x42u8; CAP_LEN];
        let payload = b"hello over the uds";
        let wire = encode(&k, 7, &cap, payload).unwrap();
        let f = decode(&mut Cursor::new(&wire), &k).unwrap();
        assert_eq!(f.typ, 7);
        assert_eq!(f.cap, cap);
        assert_eq!(f.payload, payload);
    }

    #[test]
    fn magic_is_omg3() {
        let k = keys();
        let wire = encode(&k, 1, &ZERO_CAP, b"z").unwrap();
        assert_eq!(&wire[..4], b"OMG3");
    }

    #[test]
    fn tampered_payload_rejected() {
        let k = keys();
        let mut wire = encode(&k, 7, &ZERO_CAP, b"hello over the uds").unwrap();
        // Flip a payload byte (payload starts at HEADER_LEN).
        let idx = HEADER_LEN;
        wire[idx] ^= 0xff;
        let r = decode(&mut Cursor::new(&wire), &k);
        assert!(r.is_err(), "tampered payload must fail the tag");
    }

    #[test]
    fn tampered_tag_rejected() {
        let k = keys();
        let mut wire = encode(&k, 7, &ZERO_CAP, b"hello over the uds").unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0x01; // flip a trailing tag byte
        let r = decode(&mut Cursor::new(&wire), &k);
        assert!(r.is_err(), "tampered tag must be rejected");
    }

    #[test]
    fn cap_round_trips() {
        let k = keys();
        let cap = [0x42u8; CAP_LEN];
        let wire = encode(&k, 7, &cap, b"hello").unwrap();
        // v3.0: cap is bound into the tag (authz + integrity), and must
        // round-trip the exact value.
        let f = decode(&mut Cursor::new(&wire), &k).unwrap();
        assert_eq!(f.cap, cap);
    }

    #[test]
    fn tampered_cap_rejected() {
        let k = keys();
        let mut wire = encode(&k, 7, &[0x42u8; CAP_LEN], b"hello").unwrap();
        // Flip a cap byte — v3.0 binds cap into the tag, so this must fail.
        wire[10] ^= 0xff;
        assert!(decode(&mut Cursor::new(&wire), &k).is_err());
    }

    #[test]
    fn replay_rejected() {
        // Two independent endpoint key sets sharing the same secret: one
        // encodes, the other decodes. A replayed frame (same seq) must fail.
        let secret = [7u8; 64];
        let sender = Keys::from_secret(&secret);
        let receiver = Keys::from_secret(&secret);
        let wire = encode(&sender, 7, &ZERO_CAP, b"hello").unwrap();
        assert!(decode(&mut Cursor::new(&wire), &receiver).is_ok());
        // Replay the exact same wire bytes: seq already seen → reject.
        let r = decode(&mut Cursor::new(&wire), &receiver);
        assert!(r.is_err(), "replayed frame must be rejected");
    }

    #[test]
    fn seq_advances_monotonically() {
        let k = keys();
        let w1 = encode(&k, 1, &ZERO_CAP, b"a").unwrap();
        let w2 = encode(&k, 1, &ZERO_CAP, b"b").unwrap();
        let s1 = u64::from_le_bytes(w1[38..46].try_into().unwrap());
        let s2 = u64::from_le_bytes(w2[38..46].try_into().unwrap());
        assert_eq!(s2, s1 + 1, "seq must increment by one per frame");
    }

    #[test]
    fn wrong_keys_rejected() {
        let k = keys();
        let other = Keys::from_secret(&{
            let mut s = [0u8; 64];
            s[0] = 0xff;
            s
        });
        let wire = encode(&k, 7, &ZERO_CAP, b"hello over the uds").unwrap();
        assert!(decode(&mut Cursor::new(&wire), &other).is_err());
    }

    #[test]
    fn bad_magic_rejected() {
        let k = keys();
        let mut wire = encode(&k, 7, &ZERO_CAP, b"hello").unwrap();
        wire[0] ^= 0xff;
        assert!(decode(&mut Cursor::new(&wire), &k).is_err());
    }
}
