//! Spec-conformant binary frames (OMG2) with ephemeral Wegman-Carter tags,
//! used for all inter-daemon UDS IPC.
//!
//! Wire layout (one frame per write), per the OMEGA-FORTRESS spec:
//!
//! ```text
//!   [ 4B   ]              magic "OMG2"
//!   [ 2B   ]              MsgType (u16, LE)
//!   [ 32B  ]              CapToken (32-byte capability token)
//!   [ 4B   ]              PayloadLen N (u32, LE)
//!   [ N B   ]              Payload
//!   [ 32B  ]              WC'86 tag over (MsgType || Payload)
//! ```
//!
//! The tag is computed with *ephemeral* keys: both endpoints derive
//! (k1, k2) from a per-connection secret, so a tag cannot be replayed across
//! connections. The `CapToken` carries the operator's short-lived capability
//! (issued by `omega-authd`); the receiving daemon validates it for
//! authorization, while the WC tag provides integrity/authentication.

use crate::ring::{self, Block};
use std::io::{self, Read};

/// 4-byte frame magic: "OMG2".
pub const MAGIC: [u8; 4] = *b"OMG2";
/// Capability-token field width (bytes).
pub const CAP_LEN: usize = 32;
/// Fixed header before the payload: 4 (magic) + 2 (type) + 32 (cap) + 4 (len).
pub const HEADER_LEN: usize = 4 + 2 + CAP_LEN + 4;
/// Trailing Wegman-Carter tag width (bytes).
pub const TAG_LEN: usize = 32;
/// Max payload per frame. Frames are intentionally small: this is IPC, not a
/// bulk transfer. Larger payloads are chunked by the caller.
pub const MAX_PAYLOAD: usize = 65535;
/// A daemon's own (server-issued) reply carries no operator capability.
pub const ZERO_CAP: [u8; CAP_LEN] = [0; CAP_LEN];

/// A frame's authentication context. Both endpoints must hold the same
/// 64-byte connection secret, from which the two 32-byte WC keys (k1, k2)
/// are derived (split in half). Ephemeral: a fresh secret per connection.
#[derive(Clone, Copy)]
pub struct Keys {
    pub k1: Block,
    pub k2: Block,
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
        Self { k1, k2 }
    }
}

/// A parsed, authenticated frame.
pub struct Frame {
    pub typ: u16,
    pub cap: [u8; CAP_LEN],
    pub payload: Vec<u8>,
}

/// Build the 32-byte Wegman-Carter tag for a frame's (type, payload).
pub fn tag_for(keys: &Keys, typ: u16, payload: &[u8]) -> Block {
    let mut buf = Vec::with_capacity(2 + payload.len());
    buf.extend_from_slice(&typ.to_le_bytes());
    buf.extend_from_slice(payload);
    ring::wc_tag(&keys.k1, &keys.k2, &buf)
}

/// Serialize a frame to the wire (header + payload + trailing tag).
pub fn encode(keys: &Keys, typ: u16, cap: &[u8; CAP_LEN], payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "payload exceeds MAX_PAYLOAD",
        ));
    }
    let tag = tag_for(keys, typ, payload);
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + TAG_LEN);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&typ.to_le_bytes());
    out.extend_from_slice(cap);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Read one frame from `r`, authenticating its tag. Returns `Err` on a bad
/// magic, a truncated frame, a tag mismatch, or a payload over MAX_PAYLOAD.
pub fn decode<R: Read>(r: &mut R, keys: &Keys) -> io::Result<Frame> {
    let mut hdr = [0u8; HEADER_LEN];
    r.read_exact(&mut hdr)?;
    if hdr[..4] != MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad magic"));
    }
    let typ = u16::from_le_bytes([hdr[4], hdr[5]]);
    let cap: [u8; CAP_LEN] = hdr[6..6 + CAP_LEN].try_into().unwrap();
    let len = u32::from_le_bytes([hdr[38], hdr[39], hdr[40], hdr[41]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "payload exceeds MAX_PAYLOAD",
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    let mut got_tag = [0u8; TAG_LEN];
    r.read_exact(&mut got_tag)?;
    let expect = tag_for(keys, typ, &payload);
    // Constant-time tag compare — timing on a tag byte is not a real channel
    // over UDS, but it's free.
    if !ct_eq(&got_tag, &expect) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tag mismatch"));
    }
    Ok(Frame {
        typ,
        cap,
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
    fn magic_is_omg2() {
        let k = keys();
        let wire = encode(&k, 1, &ZERO_CAP, b"z").unwrap();
        assert_eq!(&wire[..4], b"OMG2");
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
        // Cap is not part of the tag (authz is separate from integrity) but
        // must round-trip the exact value.
        let f = decode(&mut Cursor::new(&wire), &k).unwrap();
        assert_eq!(f.cap, cap);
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
