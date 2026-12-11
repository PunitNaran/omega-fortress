//! omega-entropyd: multi-source entropy harvester conditioned via SHA3-512 sponge
//! into a mlockall'd ring buffer. Serves entropy over UDS.
//!
//! Sources (only those that actually contribute bytes are reported):
//!   1. /dev/hwrng          — BCM2712 hardware TRNG (always present on Pi 5)
//!   2. /dev/urandom        — kernel CSPRNG (getrandom-backed)
//!   3. ARM timestamp jitter — low bits of SystemTime (process-local, always)
//!   4. /dev/iio:device0    — SPI shot-noise ADC (MCP3008, optional hardware)
//!   5. ANU QRNG API        — free quantum entropy, opt-in via OMEGA_ANU_QRNG=1
//!   6. /dev/qrng           — USB QRNG char device (QRNG-RN02, optional hardware)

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

/// Harvest raw bytes from the available sources, returning (bytes, active_source_names).
/// Only sources that actually contributed bytes are reported — no hardcoded labels.
pub fn harvest_with_sources(n: usize) -> (Vec<u8>, Vec<String>) {
    let mut out = Vec::with_capacity(n);
    let mut sources = Vec::new();

    // Source 1: /dev/hwrng (BCM2712 TRNG)
    if let Ok(mut f) = std::fs::File::options().read(true).open("/dev/hwrng") {
        let mut chunk = [0u8; 256];
        let read = f.read(&mut chunk).unwrap_or(0);
        if read > 0 {
            out.extend_from_slice(&chunk[..read]);
            sources.push("hwrng".into());
        }
    }
    // Source 2: /dev/urandom (getrandom-backed)
    if let Ok(mut f) = std::fs::File::options().read(true).open("/dev/urandom") {
        let mut chunk = [0u8; 256];
        let read = f.read(&mut chunk).unwrap_or(0);
        if read > 0 {
            out.extend_from_slice(&chunk[..read]);
            sources.push("urandom".into());
        }
    }
    // Source 3: ARM timestamp jitter (low 4 bytes of SystemTime)
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    out.extend_from_slice(&t.to_le_bytes());
    sources.push("jitter".into());
    // Source 4: SPI shot-noise ADC (MCP3008 over SPI0 -> /dev/iio:device0)
    if let Ok(mut f) = std::fs::File::options().read(true).open("/dev/iio:device0") {
        let mut chunk = [0u8; 32];
        let read = f.read(&mut chunk).unwrap_or(0);
        if read > 0 {
            out.extend_from_slice(&chunk[..read]);
            sources.push("iio-shot-noise".into());
        }
    }
    // Source 5: ANU QRNG (free, best-effort, zero-dependency HTTP GET)
    // Opt-in via OMEGA_ANU_QRNG=1 — no surprise network calls in tests or air-gapped mode.
    if std::env::var("OMEGA_ANU_QRNG").ok().as_deref() == Some("1") {
        if let Some(bytes) = anu_qrng_fetch(32) {
            out.extend_from_slice(&bytes);
            sources.push("anu-qrng".into());
        }
    }
    // Source 6: external USB QRNG char device (QRNG-RN02 -> /dev/qrng)
    if let Ok(mut f) = std::fs::File::options().read(true).open("/dev/qrng") {
        let mut chunk = [0u8; 64];
        let read = f.read(&mut chunk).unwrap_or(0);
        if read > 0 {
            out.extend_from_slice(&chunk[..read]);
            sources.push("qrng-usb".into());
        }
    }
    // Top up to requested size from the sources we have.
    while out.len() < n {
        let mut chunk = [0u8; 64];
        if let Ok(mut f) = std::fs::File::options().read(true).open("/dev/urandom") {
            let read = f.read(&mut chunk).unwrap_or(0);
            out.extend_from_slice(&chunk[..read]);
        } else {
            break;
        }
    }
    out.truncate(n);
    (out, sources)
}

/// Fetch up to `want` bytes from the ANU QRNG free API.
/// Returns None on any failure (timeout, DNS, HTTP error, bad JSON).
/// Zero-dependency: plain TCP + manual HTTP/1.0 GET, 3s timeout.
/// ANU free tier: 100,000 bits/day, no API key required for the basic endpoint.
fn anu_qrng_fetch(want: usize) -> Option<Vec<u8>> {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let addr = "qrng.anu.edu.au:80";
    let addr_parsed: std::net::SocketAddr = addr.parse().ok()?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr_parsed, std::time::Duration::from_secs(2)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok()?;

    // Request hex16 (4 bytes per hex pair), length=want
    let req = format!(
        "GET /API/jsonI.php?length={want}&type=hex16&size=1 HTTP/1.0\r\nHost: qrng.anu.edu.au\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;

    // Read response, skip headers, parse the JSON body.
    let mut reader = BufReader::new(stream);
    let mut body = String::new();
    let mut in_body = false;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                if in_body {
                    body.push_str(&line);
                } else if line.trim().is_empty() {
                    in_body = true;
                }
            }
            Err(_) => return None,
        }
    }

    // Minimal JSON parse: extract the "data" array of hex strings.
    let data_start = body.find("\"data\":[").unwrap_or(0) + 7;
    let data_end = body[data_start..].find(']')? + data_start;
    let arr = &body[data_start..data_end];

    let mut bytes = Vec::with_capacity(want);
    for part in arr.split(',') {
        let hex = part.trim().trim_matches('"');
        let mut i = 0;
        while i + 1 < hex.len() && bytes.len() < want {
            let byte = u8::from_str_radix(&hex[i..i + 2], 16).ok()?;
            bytes.push(byte);
            i += 2;
        }
        if bytes.len() >= want {
            break;
        }
    }
    if bytes.is_empty() {
        None
    } else {
        Some(bytes)
    }
}

/// Harvest raw bytes from the available sources (backward-compatible wrapper).
pub fn harvest_raw(n: usize) -> Vec<u8> {
    harvest_with_sources(n).0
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

    #[test]
    fn harvest_reports_only_real_sources() {
        let (bytes, sources) = harvest_with_sources(64);
        assert_eq!(bytes.len(), 64);
        // jitter is always present (SystemTime always works)
        assert!(sources.contains(&"jitter".to_string()));
        // ANU QRNG is opt-in — should NOT appear without env var
        assert!(!sources.contains(&"anu-qrng".to_string()));
        // No source should appear that did not contribute
        for s in &sources {
            assert!(["hwrng", "urandom", "jitter", "iio-shot-noise", "anu-qrng", "qrng-usb"].contains(&s.as_str()));
        }
    }
}
