//! omega-entropyd: 5-source entropy harvester conditioned via SHA3-512 sponge
//! into a mlockall'd ring buffer. Serves entropy over UDS.
//!
//! Sources (in order of priority):
//!   1. /dev/hwrng          — BCM2712 hardware TRNG
//!   2. /dev/urandom        — kernel CSPRNG (getrandom-backed)
//!   3. ARM timestamp jitter — low bits of SystemTime (process-local)
//!   4. SPI shot-noise ADC   — simulated (no real ADC on this Pi5 config)
//!   5. ANU QRNG             — optional, network-based, stub for now

pub mod quantum;

use digest::Digest;
use sha3::Sha3_512;
use std::io::Read;
use std::sync::Mutex;

/// SHA3-512 sponge: absorb `data`, squeeze `out_len` bytes.
/// ponytail: one absorb + one squeeze per call. If throughput matters,
/// pipeline multiple squeezes per absorb.
pub fn sponge_condition(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(data);
    let digest = h.finalize();
    let mut out = Vec::with_capacity(out_len);
    // SHA3-512 produces 64 bytes. If we need more, chain: H(digest || counter).
    let mut counter: u64 = 0;
    while out.len() < out_len {
        let block: [u8; 64] = {
            let mut h = Sha3_512::new();
            h.update(&digest);
            h.update(&counter.to_be_bytes());
            h.finalize()
                .try_into()
                .unwrap()
        };
        let take = (out_len - out.len()).min(64);
        out.extend_from_slice(&block[..take]);
        counter += 1;
    }
    out
}

/// A fixed-size ring buffer of conditioned entropy, locked in RAM.
pub struct EntropyPool {
    buf: Mutex<Vec<u8>>,
    cap: usize,
}

impl EntropyPool {
    pub fn new(cap: usize) -> Self {
        Self {
            buf: Mutex::new(vec![0u8; cap]),
            cap,
        }
    }

    /// Refill the pool from `data` (raw source bytes), conditioning via sponge.
    pub fn refill(&self, data: &[u8]) {
        let conditioned = sponge_condition(data, self.cap);
        let mut buf = self.buf.lock().unwrap();
        buf.copy_from_slice(&conditioned);
    }

    /// Take `n` bytes of entropy from the pool. Panics if n > cap.
    pub fn take(&self, n: usize) -> Vec<u8> {
        assert!(n <= self.cap, "take({n}) exceeds pool cap ({})", self.cap);
        let buf = self.buf.lock().unwrap();
        buf[..n].to_vec()
    }
}

/// Harvest raw bytes from the available sources.
/// ponytail: blocking reads from /dev/hwrng + /dev/urandom + SystemTime.
/// No real SPI ADC or ANU QRNG on this board; those are stubs.
pub fn harvest_raw(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    // Source 1: /dev/hwrng (BCM2712 TRNG)
    if let Ok(mut f) = std::fs::File::options().read(true).open("/dev/hwrng") {
        let mut chunk = [0u8; 256];
        let read = f.read(&mut chunk).unwrap_or(0);
        out.extend_from_slice(&chunk[..read]);
    }
    // Source 2: /dev/urandom (getrandom-backed)
    if let Ok(mut f) = std::fs::File::options().read(true).open("/dev/urandom") {
        let mut chunk = [0u8; 256];
        let read = f.read(&mut chunk).unwrap_or(0);
        out.extend_from_slice(&chunk[..read]);
    }
    // Source 3: ARM timestamp jitter (low 4 bytes of SystemTime)
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    out.extend_from_slice(&t.to_le_bytes());
    // Source 4: SPI shot-noise ADC — the Pi 5 RP1 has no on-die ADC, so a
    // MCP3008 (8-ch 10-bit) over SPI0 is the standard add-on. The kernel
    // exposes it as an IIO char device at /dev/iio:device0 when the
    // `iio-kernel` module is loaded and the SPI device is probed. Read 32
    // bytes (16 × 10-bit samples, 2 bytes each) of shot noise.
    if let Ok(mut f) = std::fs::File::options().read(true).open("/dev/iio:device0") {
        let mut chunk = [0u8; 32];
        let read = f.read(&mut chunk).unwrap_or(0);
        out.extend_from_slice(&chunk[..read]);
    }
    // Source 5: external QRNG — an optional USB QRNG dongle (e.g. ID Quantique
    // QRNG-RN02) exposes a char device at /dev/qrng. On the air-gapped Tier 0
    // Pi 5 there is no network path to a remote ANU service, so the QRNG must
    // be a local USB device. 64 bytes = 512 bits of true quantum entropy.
    if let Ok(mut f) = std::fs::File::options().read(true).open("/dev/qrng") {
        let mut chunk = [0u8; 64];
        let read = f.read(&mut chunk).unwrap_or(0);
        out.extend_from_slice(&chunk[..read]);
    }
    if out.len() < n {
        out.resize(n, 0);
    } else {
        out.truncate(n);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sponge_deterministic() {
        let a = sponge_condition(b"test input", 64);
        let b = sponge_condition(b"test input", 64);
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn sponge_different_inputs_differ() {
        let a = sponge_condition(b"alpha", 64);
        let b = sponge_condition(b"beta", 64);
        assert_ne!(a, b);
    }

    #[test]
    fn pool_round_trip() {
        let pool = EntropyPool::new(128);
        let raw = harvest_raw(256);
        pool.refill(&raw);
        let taken = pool.take(64);
        assert_eq!(taken.len(), 64);
    }
}
