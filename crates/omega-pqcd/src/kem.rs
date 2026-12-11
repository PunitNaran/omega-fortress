//! v2.0 Hybrid KEM: X25519 + FrodoKEM-1344 + HQC-256.
//!
//! Three independent key-encapsulation mechanisms, each from a different
//! algebraic family (elliptic-curve, module-lattice, code-based). The
//! combined 32-byte secret is `SHA3-512(ecdh ‖ frodo_ss ‖ hqc_ss)[..32]`,
//! so breaking the KEM requires breaking *all three* simultaneously.
//!
//! OQS key material (heap-allocated by the C library) is wrapped in
//! `Zeroizing<Box<[u8]>>` so the secret keys are wiped on drop.

use oqs::kem::{Algorithm, Kem};
use zeroize::Zeroizing;
use x25519_dalek::{PublicKey, SharedSecret as XSharedSecret, StaticSecret};
use digest::Digest;
use sha3::Sha3_512;

/// The combined 32-byte hybrid shared secret.
pub type HybridSecret = [u8; 32];

/// Recipient's long-lived key material: one X25519 static secret + one
/// FrodoKEM-1344 keypair + one HQC-256 keypair. The PQC secret keys are
/// heap-allocated by the C library and wrapped in `Zeroizing<Box<[u8]>>`
/// so they are wiped on drop.
pub struct RecipientKeys {
    pub x25519: StaticSecret,
    /// FrodoKEM-1344 (Aes variant) secret key — zeroized on drop.
    frodo_sk: Zeroizing<Box<[u8]>>,
    frodo_pk: Vec<u8>,
    /// HQC-256 secret key — zeroized on drop.
    hqc_sk: Zeroizing<Box<[u8]>>,
    hqc_pk: Vec<u8>,
}

impl RecipientKeys {
    /// X25519 public key (32 bytes).
    pub fn x25519_pk(&self) -> [u8; 32] {
        PublicKey::from(&self.x25519).to_bytes()
    }
    /// FrodoKEM-1344 public key bytes.
    pub fn frodo_pk(&self) -> &[u8] {
        &self.frodo_pk
    }
    /// HQC-256 public key bytes.
    pub fn hqc_pk(&self) -> &[u8] {
        &self.hqc_pk
    }

    /// Serialize the full keypair (secrets + public keys) so the same
    /// recipient can be reconstructed in a later process (CLI `encrypt` →
    /// `decrypt` across two invocations).
    ///
    /// Layout: `[4B x25519_ss][x25519_ss][4B frodo_sk_len][frodo_sk]
    ///          [4B frodo_pk_len][frodo_pk][4B hqc_sk_len][hqc_sk]
    ///          [4B hqc_pk_len][hqc_pk]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let xss: [u8; 32] = self.x25519.to_bytes();
        let mut v = Vec::new();
        v.extend_from_slice(&(xss.len() as u32).to_be_bytes());
        v.extend_from_slice(&xss);
        v.extend_from_slice(&(self.frodo_sk.len() as u32).to_be_bytes());
        v.extend_from_slice(self.frodo_sk.as_ref());
        v.extend_from_slice(&(self.frodo_pk.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.frodo_pk);
        v.extend_from_slice(&(self.hqc_sk.len() as u32).to_be_bytes());
        v.extend_from_slice(self.hqc_sk.as_ref());
        v.extend_from_slice(&(self.hqc_pk.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.hqc_pk);
        v
    }

    /// Rebuild from `to_bytes`.
    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        let mut off = 0usize;
        let rd = |b: &[u8], off: &mut usize| -> Result<Vec<u8>, String> {
            if *off + 4 > b.len() {
                return Err("truncated len".into());
            }
            let l = u32::from_be_bytes(b[*off..*off + 4].try_into().unwrap()) as usize;
            *off += 4;
            if *off + l > b.len() {
                return Err("truncated field".into());
            }
            let out = b[*off..*off + l].to_vec();
            *off += l;
            Ok(out)
        };
        let xss = rd(b, &mut off)?;
        if xss.len() != 32 {
            return Err("x25519 ss must be 32".into());
        }
        let arr: [u8; 32] = xss[..32].try_into().unwrap();
        let x25519 = StaticSecret::from(arr);
        let frodo_sk = rd(b, &mut off)?;
        let frodo_pk = rd(b, &mut off)?;
        let hqc_sk = rd(b, &mut off)?;
        let hqc_pk = rd(b, &mut off)?;
        Ok(Self {
            x25519,
            frodo_sk: Zeroizing::new(frodo_sk.into_boxed_slice()),
            frodo_pk,
            hqc_sk: Zeroizing::new(hqc_sk.into_boxed_slice()),
            hqc_pk,
        })
    }

    /// Generate a fresh keypair for all three KEMs.
    pub fn new() -> Self {
        oqs::init();

        let x25519 =
            StaticSecret::random_from_rng(&mut OsRng10(rand::rngs::OsRng));

        // FrodoKEM-1344 (Aes)
        let frodo = Kem::new(Algorithm::FrodoKem1344Aes).expect("FrodoKEM-1344 not available");
        let (fpk, fsk) = frodo.keypair().expect("FrodoKEM keygen");

        // HQC-256
        let hqc = Kem::new(Algorithm::Hqc256).expect("HQC-256 not available");
        let (hpk, hsk) = hqc.keypair().expect("HQC keygen");

        RecipientKeys {
            x25519,
            frodo_sk: Zeroizing::new(fsk.into_vec().into_boxed_slice()),
            frodo_pk: fpk.into_vec(),
            hqc_sk: Zeroizing::new(hsk.into_vec().into_boxed_slice()),
            hqc_pk: hpk.into_vec(),
        }
    }
}

/// Initiator's KEM output, handed to the recipient.
pub struct SenderOutput {
    pub x25519_pk: [u8; 32],
    pub frodo_ct: Vec<u8>,
    pub hqc_ct: Vec<u8>,
}

/// Pack the `SenderOutput` into a flat byte string for the wire.
/// Layout: `[32B x25519_pk] [4B frodo_ct_len BE] [frodo_ct] [4B hqc_ct_len BE] [hqc_ct]`
pub fn sender_output_bytes(out: &SenderOutput) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + 4 + out.frodo_ct.len() + 4 + out.hqc_ct.len());
    v.extend_from_slice(&out.x25519_pk);
    v.extend_from_slice(&(out.frodo_ct.len() as u32).to_be_bytes());
    v.extend_from_slice(&out.frodo_ct);
    v.extend_from_slice(&(out.hqc_ct.len() as u32).to_be_bytes());
    v.extend_from_slice(&out.hqc_ct);
    v
}

/// Unpack a `SenderOutput` from its wire bytes.
pub fn sender_output_from_bytes(bytes: &[u8]) -> Option<SenderOutput> {
    if bytes.len() < 32 + 4 + 4 {
        return None;
    }
    let xpk: [u8; 32] = bytes[0..32].try_into().ok()?;
    let frodo_len = u32::from_be_bytes(bytes[32..36].try_into().ok()?) as usize;
    let frodo_start = 36;
    let frodo_end = frodo_start + frodo_len;
    if frodo_end + 4 > bytes.len() {
        return None;
    }
    let frodo_ct = bytes[frodo_start..frodo_end].to_vec();
    let hqc_len = u32::from_be_bytes(bytes[frodo_end..frodo_end + 4].try_into().ok()?) as usize;
    let hqc_start = frodo_end + 4;
    let hqc_end = hqc_start + hqc_len;
    if hqc_end > bytes.len() {
        return None;
    }
    let hqc_ct = bytes[hqc_start..hqc_end].to_vec();
    Some(SenderOutput {
        x25519_pk: xpk,
        frodo_ct,
        hqc_ct,
    })
}

/// KDF: SHA3-512 over the concatenation of all three raw shared secrets,
/// truncated to 32 bytes. This is the NIST-standard hybrid composition.
fn kdf(ecdh: &[u8; 32], frodo_ss: &[u8], hqc_ss: &[u8]) -> HybridSecret {
    let mut h = Sha3_512::new();
    h.update(ecdh);
    h.update(frodo_ss);
    h.update(hqc_ss);
    let full = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// Initiate the KEM: ephemeral X25519 + FrodoKEM-1344 + HQC-256
/// encapsulation against the recipient's *stored* public keys.
pub fn encapsulate(recipient: &RecipientKeys) -> (HybridSecret, SenderOutput) {
    oqs::init();

    // X25519 ephemeral
    let xep = StaticSecret::random_from_rng(&mut OsRng10(rand::rngs::OsRng));
    let xpk = PublicKey::from(&xep);
    let recip_xpk = PublicKey::from(&recipient.x25519);
    let ecdh: XSharedSecret = xep.diffie_hellman(&recip_xpk);
    let ecdh_bytes: [u8; 32] = ecdh.to_bytes();

    // FrodoKEM-1344
    let frodo = Kem::new(Algorithm::FrodoKem1344Aes).expect("FrodoKEM-1344");
    let (frodo_ct, frodo_ss) = frodo
        .encapsulate(frodo.public_key_from_bytes(&recipient.frodo_pk).expect("frodo pk len"))
        .expect("FrodoKEM encapsulate");
    let frodo_ct_bytes = frodo_ct.into_vec();
    let frodo_ss_bytes = frodo_ss.into_vec();

    // HQC-256
    let hqc = Kem::new(Algorithm::Hqc256).expect("HQC-256");
    let (hqc_ct, hqc_ss) = hqc
        .encapsulate(hqc.public_key_from_bytes(&recipient.hqc_pk).expect("hqc pk len"))
        .expect("HQC encapsulate");
    let hqc_ct_bytes = hqc_ct.into_vec();
    let hqc_ss_bytes = hqc_ss.into_vec();

    let secret = kdf(&ecdh_bytes, &frodo_ss_bytes, &hqc_ss_bytes);

    (
        secret,
        SenderOutput {
            x25519_pk: xpk.to_bytes(),
            frodo_ct: frodo_ct_bytes,
            hqc_ct: hqc_ct_bytes,
        },
    )
}

/// Recipient derives the same `HybridSecret` from the sender's output.
pub fn decapsulate(recipient: &RecipientKeys, out: SenderOutput) -> HybridSecret {
    oqs::init();

    // X25519
    let sender_xpk = PublicKey::from(out.x25519_pk);
    let ecdh: XSharedSecret = recipient.x25519.diffie_hellman(&sender_xpk);
    let ecdh_bytes: [u8; 32] = ecdh.to_bytes();

    // FrodoKEM-1344
    let frodo = Kem::new(Algorithm::FrodoKem1344Aes).expect("FrodoKEM-1344");
    let frodo_sk = frodo
        .secret_key_from_bytes(recipient.frodo_sk.as_ref())
        .expect("FrodoKEM sk");
    let frodo_ct = frodo
        .ciphertext_from_bytes(&out.frodo_ct)
        .expect("FrodoKEM ct");
    let frodo_ss = frodo
        .decapsulate(frodo_sk, frodo_ct)
        .expect("FrodoKEM decapsulate");
    let frodo_ss_bytes = frodo_ss.into_vec();

    // HQC-256
    let hqc = Kem::new(Algorithm::Hqc256).expect("HQC-256");
    let hqc_sk = hqc
        .secret_key_from_bytes(recipient.hqc_sk.as_ref())
        .expect("HQC sk");
    let hqc_ct = hqc
        .ciphertext_from_bytes(&out.hqc_ct)
        .expect("HQC ct");
    let hqc_ss = hqc
        .decapsulate(hqc_sk, hqc_ct)
        .expect("HQC decapsulate");
    let hqc_ss_bytes = hqc_ss.into_vec();

    kdf(&ecdh_bytes, &frodo_ss_bytes, &hqc_ss_bytes)
}

/// Convenience: decapsulate from packed wire bytes.
pub fn decapsulate_bytes(recipient: &RecipientKeys, wire: &[u8]) -> HybridSecret {
    let out = sender_output_from_bytes(wire).expect("bad SenderOutput");
    decapsulate(recipient, out)
}

/// Adapter: rand 0.8's `OsRng` → rand_core 0.10 `TryRng<Error = Infallible>`.
pub struct OsRng10(pub rand::rngs::OsRng);

impl rand_core::TryRng for OsRng10 {
    type Error = rand_core::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        use rand::RngCore;
        Ok(self.0.next_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        use rand::RngCore;
        Ok(self.0.next_u64())
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        use rand::RngCore;
        self.0.fill_bytes(dst);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for OsRng10 {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triple_kem_round_trips() {
        let recip = RecipientKeys::new();
        let (ss_sender, out) = encapsulate(&recip);
        let ss_recip = decapsulate(&recip, out);
        assert_eq!(
            ss_sender, ss_recip,
            "sender and recipient triple-KEM secrets must be identical"
        );
        assert!(
            ss_sender.iter().any(|&b| b != 0),
            "shared secret should be non-zero"
        );
    }

    #[test]
    fn decapsulate_bytes_matches_direct() {
        let recip = RecipientKeys::new();
        let (ss_direct, out) = encapsulate(&recip);
        let wire = sender_output_bytes(&out);
        let ss_bytes = decapsulate_bytes(&recip, &wire);
        assert_eq!(ss_direct, ss_bytes);
    }

    #[test]
    fn wire_round_trip() {
        let recip = RecipientKeys::new();
        let (_, out) = encapsulate(&recip);
        let wire = sender_output_bytes(&out);
        let back = sender_output_from_bytes(&wire).expect("wire round-trip");
        assert_eq!(out.x25519_pk, back.x25519_pk);
        assert_eq!(out.frodo_ct, back.frodo_ct);
        assert_eq!(out.hqc_ct, back.hqc_ct);
    }

    // ponytail: std::time bench, not criterion — one number is enough,
    // upgrade to criterion if this becomes a CI gate.
    #[test]
    fn bench_triple_kem_throughput() {
        let recip = RecipientKeys::new();
        let n = 200u32; // warm-up + measure; KEM keygen is one-time
        // warm
        for _ in 0..10 {
            let (_, out) = encapsulate(&recip);
            let _ = decapsulate(&recip, out);
        }
        let t0 = std::time::Instant::now();
        for _ in 0..n {
            let (_, out) = encapsulate(&recip);
            let _ = decapsulate(&recip, out);
        }
        let elapsed = t0.elapsed();
        let ops = n as f64 / elapsed.as_secs_f64();
        let wire = sender_output_bytes(&{ let (ss, o) = encapsulate(&recip); let _ = ss; o });
        let mb = wire.len() as f64 / 1_048_576.0;
        println!("triple-KEM (X25519+Frodo1344+HQC256): {ops:.0} ops/s, {mb:.2} MiB/op, {elapsed:?} for {n}");
    }
}
