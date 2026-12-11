//! omega-dioded: one-way optical diode framing on GPIO 14 TX.
//!
//! The diode is strictly one-way (Pi 5 → Pi Zero 2 W): no clock, no return
//! channel, so every frame is self-delimiting. The testable core here is the
//! bit-level NRZ framing: a 64-bit header (type + chaff bit + length +
//! CRC-16) followed by the payload, serialized to a flat bit vector that the
//! GPIO TX driver clocks out. Chaff frames are interleaved with real frames so
//! a passive eavesdropper cannot tell them apart by shape.
//!
//! The GPIO-14 TX driver itself is a marked integration point (aarch64-only,
//! `sysfs` gpiochip); the framing math is host-testable.

/// Frame type space. 4 bits.
pub const FT_REAL: u8 = 0x01;
pub const FT_CHAFF: u8 = 0x02;
pub const FT_HEARTBEAT: u8 = 0x03;

const MAGIC: u16 = 0xD10E; // "diode" — first 16 bits of every header
const HEADER_BITS: usize = 64;

/// One on-the-wire frame: header + payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub typ: u8,
    /// True for semantic-chaff frames (same shape as real frames).
    pub chaff: bool,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn real(typ: u8, payload: Vec<u8>) -> Self {
        Frame { typ, chaff: false, payload }
    }
    pub fn chaff(payload: Vec<u8>) -> Self {
        Frame { typ: FT_CHAFF, chaff: true, payload }
    }
}

/// CRC over the whole frame (8-byte header body + payload), so ANY bit flip —
/// header or payload — is detected on the one-way channel.
fn full_crc(f: &Frame) -> u16 {
    let body = header_body(f);
    let mut buf = Vec::with_capacity(8 + f.payload.len());
    buf.extend_from_slice(&body);
    buf.extend_from_slice(&f.payload);
    crc16_ccitt(&buf)
}

/// Pack the 64-bit header: `[16B magic][4B type][1B chaff][18B len][16B crc][8B pad]`.
fn header(f: &Frame) -> u64 {
    let len = f.payload.len() as u64;
    let crc = full_crc(f);
    let mut h: u64 = 0;
    h |= (MAGIC as u64) << 48;
    h |= ((f.typ & 0x0f) as u64) << 44;
    h |= ((f.chaff as u64) & 1) << 43;
    h |= (len & 0x3_ffff) << 25;
    h |= (crc as u64) << 9;
    h
}

/// The 8 bytes the CRC is computed over: magic+type+chaff+len (BE).
fn header_body(f: &Frame) -> [u8; 8] {
    let len = f.payload.len() as u64;
    let mut b = [0u8; 8];
    b[0..2].copy_from_slice(&MAGIC.to_be_bytes());
    b[2] = f.typ & 0x0f;
    b[3] = (f.chaff as u8) | (((len >> 14) & 0x03) as u8) << 1;
    b[4..6].copy_from_slice(&((len & 0x3_ffff) as u16).to_be_bytes());
    b
}

/// Serialize frames (in order) into a flat NRZ bit vector. `true` = mark (high),
/// `false` = space (low), MSB-first. This is exactly the sequence GPIO 14 clocks.
pub fn encode_bitstream(frames: &[Frame]) -> Vec<bool> {
    let mut bits: Vec<bool> = Vec::new();
    for f in frames {
        let h = header(f);
        for i in (0..64).rev() {
            bits.push((h >> i) & 1 == 1);
        }
        for b in &f.payload {
            for i in (0..8).rev() {
                bits.push((b >> i) & 1 == 1);
            }
        }
    }
    bits
}

/// Decode a bit vector back into frames. Returns the frames plus a `crc_fail`
/// count (frames whose CRC did not verify — a bit flip on the optical channel).
pub fn decode_bitstream(bits: &[bool]) -> (Vec<Frame>, usize) {
    let mut frames = Vec::new();
    let mut crc_fail = 0usize;
    let mut i = 0usize;
    while i + HEADER_BITS <= bits.len() {
        let mut h: u64 = 0;
        for k in 0..HEADER_BITS {
            h = (h << 1) | (bits[i + k] as u64);
        }
        i += HEADER_BITS;
        let magic = ((h >> 48) & 0xffff) as u16;
        if magic != MAGIC {
            // Lost sync — scan forward to the next magic.
            i = next_magic(bits, i).unwrap_or(bits.len());
            continue;
        }
        let typ = ((h >> 44) & 0x0f) as u8;
        let chaff = ((h >> 43) & 1) == 1;
        let len = ((h >> 25) & 0x3_ffff) as usize;
        let crc = ((h >> 9) & 0xffff) as u16;
        if i + len * 8 > bits.len() {
            break; // truncated
        }
        let mut payload = Vec::with_capacity(len);
        for _ in 0..len {
            let mut byte = 0u8;
            for k in 0..8 {
                byte = (byte << 1) | (bits[i + k] as u8);
            }
            i += 8;
            payload.push(byte);
        }
        let f = Frame { typ, chaff, payload };
        if full_crc(&f) != crc {
            crc_fail += 1;
        }
        frames.push(f);
    }
    (frames, crc_fail)
}

/// Find the next 16-bit magic starting at or after `from` (bit index).
fn next_magic(bits: &[bool], from: usize) -> Option<usize> {
    let mut j = from;
    while j + 16 <= bits.len() {
        let mut m: u16 = 0;
        for k in 0..16 {
            m = (m << 1) | (bits[j + k] as u16);
        }
        if m == MAGIC {
            return Some(j);
        }
        j += 1;
    }
    None
}

/// CRC-16 (CCITT-FALSE): poly 0x1021, init 0xFFFF, no reflect, no xorout.
/// Check value: crc16("123456789") == 0x29B1.
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            // Standard bitwise CRC-16: test the MSB *before* a single-bit shift.
            if crc & 0x8000 != 0 {
                crc = ((crc << 1) ^ 0x1021) & 0xffff;
            } else {
                crc = (crc << 1) & 0xffff;
            }
        }
    }
    crc
}

/// Interleave real and chaff frames at the given chaff ratio (1 chaff per
/// `ratio` real frames). Returns the transmit-ordered sequence.
pub fn interleave(real: &[Frame], chaff: &[Frame], ratio: usize) -> Vec<Frame> {
    if ratio == 0 || chaff.is_empty() {
        return real.to_vec();
    }
    let mut out: Vec<Frame> = Vec::with_capacity(real.len() + chaff.len());
    let mut ci = 0usize;
    for (ri, f) in real.iter().enumerate() {
        out.push(f.clone());
        // Insert a chaff after every `ratio`-th real frame.
        if (ri + 1) % ratio == 0 && ci < chaff.len() {
            out.push(chaff[ci].clone());
            ci += 1;
        }
    }
    // Append any leftover chaff.
    while ci < chaff.len() {
        out.push(chaff[ci].clone());
        ci += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_single_frame() {
        let f = Frame::real(FT_REAL, b"hello diode".to_vec());
        let bits = encode_bitstream(&[f.clone()]);
        let (frames, fail) = decode_bitstream(&bits);
        assert_eq!(fail, 0, "clean stream must have no CRC failures");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0], f);
    }

    #[test]
    fn bit_flip_is_detected() {
        let f = Frame::real(FT_REAL, vec![0u8; 32]);
        let mut bits = encode_bitstream(&[f]);
        bits[70] = !bits[70]; // flip one payload bit
        let (_, fail) = decode_bitstream(&bits);
        assert_eq!(fail, 1, "a flipped bit must trip exactly one CRC failure");
    }

    #[test]
    fn multi_frame_stream_round_trips() {
        let real = vec![
            Frame::real(FT_REAL, b"one".to_vec()),
            Frame::real(FT_REAL, b"two".to_vec()),
            Frame::real(FT_HEARTBEAT, vec![]),
        ];
        let chaff = vec![
            Frame::chaff(vec![0xAB; 16]),
            Frame::chaff(vec![0xCD; 8]),
            Frame::chaff(vec![0xEF; 4]),
        ];
        // ratio 1 → a chaff after every real frame: 3 real + 3 chaff = 6.
        let stream = interleave(&real, &chaff, 1);
        assert_eq!(stream.len(), 6, "3 real + 3 chaff at ratio 1");
        let bits = encode_bitstream(&stream);
        let (frames, fail) = decode_bitstream(&bits);
        assert_eq!(fail, 0);
        assert_eq!(frames.len(), 6);
        assert_eq!(frames[0].payload, b"one");
        assert!(frames[1].chaff, "position 1 must be the inserted chaff");
        assert_eq!(frames[2].payload, b"two");
        assert!(frames[3].chaff);
    }

    #[test]
    fn empty_payload_frame() {
        let f = Frame::real(FT_HEARTBEAT, vec![]);
        let bits = encode_bitstream(&[f.clone()]);
        let (frames, fail) = decode_bitstream(&bits);
        assert_eq!(fail, 0);
        assert_eq!(frames[0].payload.len(), 0);
    }

    #[test]
    fn crc_is_stable() {
        // Known CCITT-FALSE check value: crc16("123456789") == 0x29b1.
        assert_eq!(crc16_ccitt(b"123456789"), 0x29b1);
    }
}
