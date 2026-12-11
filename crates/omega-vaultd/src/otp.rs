//! Constant-time One-Time Pad.
//!
//! The pad must be byte-for-byte the same length as the message, and the XOR
//! must have no data-dependent branch (XOR is a single op, so a plain loop is
//! already constant-time). A pad byte is *never* reused: one pad, one message.

/// Total bytes to draw from `omega-entropyd` for a message of `msg_len`
/// bytes: the `msg_len`-byte pad plus 32 bytes of Wegman-Carter key material
/// (two 16-byte keys, k1/k2), per the spec's "exact byte length + 32".
pub fn pad_budget(msg_len: usize) -> usize {
    msg_len + 32
}

/// `pad ^ msg`, element-wise. Panics (not a silent bug) on length mismatch,
/// because reusing a short pad is a catastrophic, not a recoverable, error.
pub fn xor(pad: &[u8], msg: &[u8]) -> Vec<u8> {
    assert_eq!(pad.len(), msg.len(), "pad and message must be equal length");
    pad.iter().zip(msg).map(|(a, b)| a ^ b).collect()
}

/// Decrypt is the same function: OTP is symmetric (XOR is its own inverse).
/// Provided as a named alias so call sites read as intent.
pub fn decrypt(ciphertext: &[u8], pad: &[u8]) -> Vec<u8> {
    xor(ciphertext, pad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_known() {
        let pad: Vec<u8> = (0..16u8).collect();
        let msg: Vec<u8> = (0..16u8).rev().collect(); // 15,14,...,0
        let out = xor(&pad, &msg);
        // pad[i] ^ msg[i] = i ^ (15 - i)
        assert_eq!(out[0], 0u8 ^ 15);
        assert_eq!(out[7], 7u8 ^ 8);
        assert_eq!(out[15], 15u8 ^ 0);
    }

    #[test]
    fn encrypt_then_decrypt_round_trips() {
        let pad: Vec<u8> = (0..=255u8).cycle().take(64).collect();
        // 64-byte message so the pad and message are equal length.
        let msg: Vec<u8> = (0..64u8).map(|i| (i * 3 + 1) as u8).collect();
        let ct = xor(&pad, &msg);
        let pt = decrypt(&ct, &pad);
        assert_eq!(pt, msg);
    }

    #[test]
    fn all_ff_pad_is_complement() {
        let pad = [0xffu8; 4];
        let msg = [1u8, 2, 3, 4];
        assert_eq!(xor(&pad, &msg), [0xfe, 0xfd, 0xfc, 0xfb]);
    }

    #[test]
    #[should_panic]
    fn length_mismatch_panics() {
        xor(&[1, 2, 3], &[1, 2]);
    }

    #[test]
    fn budget_is_msg_plus_32() {
        assert_eq!(pad_budget(0), 32);
        assert_eq!(pad_budget(100), 132);
    }
}
