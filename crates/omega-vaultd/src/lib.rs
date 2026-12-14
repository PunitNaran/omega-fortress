//! `omega-vaultd`: the cryptographic core.
//!
//! Holds master seeds, executes the One-Time Pad XOR, Wegman-Carter MACs
//! (delegated to `omega-proto`), GF(2^56) Shamir splitting, and multipass
//! fsync pad shredding.
//!
//! Layout:
//! - `otp`    — constant-time one-time pad
//! - `shamir` — 3-of-5 secret sharing over GF(2^56)
//! - `shred`  — multipass overwrite + fsync for used pads

pub mod otp;
pub mod shamir;
pub mod shred;

/// Serialise a Shamir share: `[x: u64 LE][count: u32 LE][y0..yn: u64 LE each]`.
pub fn share_to_bytes(s: &shamir::Share) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 4 + 8 * s.ys.len());
    out.extend_from_slice(&s.x.0.to_le_bytes());
    out.extend_from_slice(&(s.ys.len() as u32).to_le_bytes());
    for y in &s.ys {
        out.extend_from_slice(&y.0.to_le_bytes());
    }
    out
}

/// Parse a share back from `share_to_bytes`. `None` on a malformed blob.
pub fn share_from_bytes(b: &[u8]) -> Option<shamir::Share> {
    if b.len() < 12 {
        return None;
    }
    let x = u64::from_le_bytes(b[0..8].try_into().ok()?);
    let count = u32::from_le_bytes(b[8..12].try_into().ok()?) as usize;
    if b.len() != 12 + 8 * count {
        return None;
    }
    let mut ys = Vec::with_capacity(count);
    for i in 0..count {
        let y = u64::from_le_bytes(b[12 + 8 * i..20 + 8 * i].try_into().ok()?);
        ys.push(shamir::F(y));
    }
    Some(shamir::Share { x: shamir::F(x), ys })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_round_trip() {
        // Split a 9-byte secret 3-of-5, serialise every share, parse it back,
        // reconstruct from any 3 and compare.
        let secret = b"omega-test";
        let shares = shamir::split(secret, 5, 3, &mut {
            let mut s = [7u8; 8];
            move || {
                let mut t = [0u8; 8];
                t.copy_from_slice(&s);
                s = s.iter().map(|b| b.wrapping_mul(31).wrapping_add(17)).collect::<Vec<u8>>().try_into().unwrap();
                u64::from_le_bytes(t)
            }
        });
        let blobs: Vec<Vec<u8>> = shares.iter().map(share_to_bytes).collect();
        let parsed: Vec<shamir::Share> = blobs.iter().map(|b| share_from_bytes(b).unwrap()).collect();
        let refs: Vec<&shamir::Share> = parsed.iter().take(3).collect();
        assert_eq!(shamir::reconstruct(&refs, 3), secret.to_vec());
        // Malformed blobs are rejected, not panicked on.
        assert!(share_from_bytes(&[0u8; 4]).is_none());
        assert!(share_from_bytes(&[0xff; 13]).is_none());
    }
}