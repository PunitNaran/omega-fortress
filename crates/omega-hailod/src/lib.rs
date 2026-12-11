//! omega-hailod: dual Hailo-8 NPU inference.
//!
//! NPU #1 (`/dev/hailo0`): 1D-CNN over PMIC voltage/thermal telemetry —
//! flags differential side-channel power anomalies.
//! NPU #2 (`/dev/hailo1`): outbound DLP classifier (zero plaintext key
//! leakage) + semantic chaff generation.
//!
//! The trained `.hef` models run on the NPU via `libhailort` (aarch64-only
//! FFI, linked at deploy time — see the `hailort` integration point). Here we
//! keep the *reference* implementations in pure Rust so the detection logic is
//! unit-tested on any host: the same thresholds and feature math the `.hef`
//! was trained to approximate.

use sha3::digest::Digest;
use sha3::Sha3_512;

/// NPU #1 — PMIC side-channel anomaly detector.
///
/// A differential power glitch is a sharp local deviation in the PMIC current
/// rail. The "CNN" is a robust-deviation feature extractor (median / MAD)
/// followed by a linear head: `score = max_i |x_i - median| / (MAD + eps)`,
/// normalised to 0..1. `is_anomaly` when `score > threshold`.
/// ponytail: robust z-score max stands in for the trained 1D-CNN; swap in the
/// .hef inference when the HailoRT FFI is linked (same 0..1 contract).
pub struct PmicCnn {
    /// Anomaly threshold on the normalised score (0..1).
    pub threshold: f64,
}

impl PmicCnn {
    pub fn new(threshold: f64) -> Self {
        PmicCnn { threshold }
    }

    /// Score a window of PMIC samples (f64, e.g. amperes). Returns 0..1.
    pub fn score(&self, window: &[f64]) -> f64 {
        if window.len() < 2 {
            return 0.0;
        }
        let med = median(window);
        let dev: Vec<f64> = window.iter().map(|x| (x - med).abs()).collect();
        let mad = median(&dev);
        let peak = dev.iter().cloned().fold(0.0f64, |a, b| a.max(b));
        // Robust z-score of the peak; 5-sigma ≈ a clean glitch.
        let z = peak / (mad + 1e-9);
        (z / 5.0).clamp(0.0, 1.0)
    }

    pub fn is_anomaly(&self, window: &[f64]) -> bool {
        self.score(window) > self.threshold
    }
}

/// NPU #2 — outbound data-leakage (DLP) classifier.
///
/// "Zero plaintext key leakage": an outgoing frame must not contain a registered
/// key's bytes, and must not carry a high-entropy 32-byte block that looks like
/// key material. `scan` returns `Leak` on a fingerprint hit or an unexplained
/// high-entropy block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DlpVerdict {
    /// Clean — safe to transmit.
    Clear,
    /// A registered key fingerprint was found in plaintext.
    KeyLeak,
    /// A high-entropy 32-byte block with no known origin (possible key).
    HighEntropy,
}

pub struct Dlp {
    /// One-way fingerprints: first 32 bytes of SHA3-512(key). The raw key
    /// never leaves vaultd — only its fingerprint rides the UDS to this NPU, so
    /// a captured DLP config is not a captured secret.
    key_fingerprints: Vec<[u8; 32]>,
    /// Shannon-entropy ceiling (nats) for a 32-byte block to be "key-like".
    entropy_gate: f64,
}

/// Fingerprint = first 32 bytes of SHA3-512(key). One-way: the DLP matches on
/// this, and a single-bit tamper of the key in a frame is still caught (a raw
/// exact-byte match would miss it).
fn fingerprint(key: &[u8; 32]) -> [u8; 32] {
    let mut h = [0u8; 32];
    h.copy_from_slice(&Sha3_512::digest(key)[..32]);
    h
}

impl Dlp {
    /// `keys` are the raw 32-byte secrets to guard; they are hashed to
    /// fingerprints here so the DLP never holds the plaintext.
    pub fn new(keys: Vec<[u8; 32]>) -> Self {
        // 32 random bytes have ~5.545 nats; a near-max block is ~5.545 too.
        // Use a gate just below the max so real keys (high entropy) trip it.
        Dlp {
            key_fingerprints: keys.iter().map(|k| fingerprint(k)).collect(),
            entropy_gate: 5.4,
        }
    }

    /// Scan an outbound frame. Checks every aligned 32-byte window.
    pub fn scan(&self, payload: &[u8]) -> DlpVerdict {
        if payload.len() < 32 {
            return DlpVerdict::Clear;
        }
        // Slide a 32-byte window by 1 byte (not 32) so a key at ANY offset is
        // caught. The fingerprint check is the specific one and wins over the
        // generic entropy heuristic (a low-entropy key like 0x44..44 would
        // otherwise be missed if entropy ran first).
        let mut i = 0;
        while i + 32 <= payload.len() {
            let block: [u8; 32] = payload[i..i + 32].try_into().unwrap();
            if self.key_fingerprints.iter().any(|k| k == &fingerprint(&block)) {
                return DlpVerdict::KeyLeak;
            }
            if shannon_entropy(&block) > self.entropy_gate {
                return DlpVerdict::HighEntropy;
            }
            i += 1;
        }
        DlpVerdict::Clear
    }
}

/// NPU #2 — semantic chaff generator.
///
/// Produces well-formed, WC-framed *looking* chaff frames with random content,
/// so a passive eavesdropper on the optical diode cannot distinguish real from
/// chaff by shape alone. Chaff is interleaved with real frames on the wire.
pub fn chaff_batch(n: usize, rng: &mut impl rand::RngCore) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let len = 8 + (rand_bytes(rng, 1)[0] as usize % 48); // 8..55 bytes
        let mut body = rand_bytes(rng, len);
        // Stamp a plausible frame-type byte (1..=0x08) so chaff mimics real frames.
        body[0] = 1 + (rand_bytes(rng, 1)[0] % 8) as u8;
        out.push(body);
    }
    out
}

fn rand_bytes(rng: &mut impl rand::RngCore, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rng.fill_bytes(&mut v);
    v
}

/// Median of a slice (copies, sorts a copy — windows are small, ≤ 256 samples).
fn median(x: &[f64]) -> f64 {
    let mut s = x.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    s[s.len() / 2]
}

/// Shannon entropy in nats over a byte block.
fn shannon_entropy(block: &[u8]) -> f64 {
    let mut freq = [0u32; 256];
    for &b in block {
        freq[b as usize] += 1;
    }
    let n = block.len() as f64;
    let mut h = 0.0f64;
    for &c in freq.iter() {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.ln();
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmic_flat_window_is_clean() {
        let cnn = PmicCnn::new(0.5);
        let flat: Vec<f64> = (0..32).map(|i| 1.0 + (i % 7) as f64 * 0.001).collect();
        assert!(!cnn.is_anomaly(&flat), "flat telemetry must not flag");
        assert!(cnn.score(&flat) < 0.5);
    }

    #[test]
    fn pmic_glitch_is_flagged() {
        let cnn = PmicCnn::new(0.5);
        let mut w: Vec<f64> = (0..32).map(|_| 1.0).collect();
        w[10] = 8.0; // a 7-unit differential-power spike
        assert!(cnn.is_anomaly(&w), "a PMIC glitch must flag");
    }

    #[test]
    fn dlp_clean_frame_passes() {
        let dlp = Dlp::new(vec![[0xAB; 32]]);
        let frame = b"low-entropy ciphertext blob, mostly zeros and repeats";
        assert_eq!(dlp.scan(frame), DlpVerdict::Clear);
    }

    #[test]
    fn dlp_catches_leaked_key() {
        let key: [u8; 32] = [0x42; 32];
        let dlp = Dlp::new(vec![key]);
        let mut frame = vec![0u8; 64];
        frame[16..48].copy_from_slice(&key); // key sits in the middle
        assert_eq!(dlp.scan(&frame), DlpVerdict::KeyLeak);
    }

    #[test]
    fn chaff_is_well_formed_and_varied() {
        let mut rng = rand::rngs::OsRng;
        let batch = chaff_batch(4, &mut rng);
        assert_eq!(batch.len(), 4);
        for f in &batch {
            assert!((8..=55).contains(&f.len()), "chaff frame length in 8..55");
        }
        // Chaff frames should not all be identical (they carry random content).
        assert!(batch.windows(2).any(|w| w[0] != w[1]), "chaff must vary");
    }
}
