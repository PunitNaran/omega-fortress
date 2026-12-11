//! SLH-DSA-256s (FIPS 205) via the `slh_dsa` crate.
//!
//! `Shake256s` is the 256-bit-security "s" (fast) parameter set.

use slh_dsa::signature::{Signer, Verifier};
use std::convert::AsRef;
use slh_dsa::{SigningKey, VerifyingKey, Shake256s};

/// Re-exported so `slh::Signature` is reachable from the bin target.
pub use slh_dsa::Signature;

pub fn keygen(rng: &mut impl rand_core::CryptoRng) -> (SigningKey<Shake256s>, VerifyingKey<Shake256s>) {
    let sk = SigningKey::<Shake256s>::new(rng);
    // VerifyingKey is Clone (not Copy); clone it out of the AsRef target so the
    // &sk borrow ends before the tuple move, letting both escape owned.
    let vk = sk.as_ref().clone();
    (sk, vk)
}

/// Sign `msg`. The randomizer is drawn from the key's pk_seed (FIPS 205 default).
pub fn sign(sk: &SigningKey<Shake256s>, msg: &[u8]) -> Signature<Shake256s> {
    sk.sign(msg)
}

pub fn verify(vk: &VerifyingKey<Shake256s>, msg: &[u8], sig: &Signature<Shake256s>) -> bool {
    vk.verify(msg, sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counter(u64);
    impl rand_core::TryRng for Counter {
        type Error = rand_core::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            self.0 = self.0.wrapping_add(1).wrapping_mul(0x9E3779B97F4A7C15);
            Ok(self.0 as u32)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 = self.0.wrapping_add(1).wrapping_mul(0x9E3779B97F4A7C15);
            Ok(self.0)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                let v = self.try_next_u64().unwrap().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for Counter {}
    fn rng() -> Counter {
        Counter(1)
    }

    #[test]
    fn slh_round_trip() {
        let (sk, vk) = keygen(&mut rng());
        let msg = b"sovereign vault root key, FIPS 205 SLH-DSA-256s";
        let sig = sign(&sk, msg);
        assert!(verify(&vk, msg, &sig), "valid SLH-DSA sig must verify");
    }

    #[test]
    fn slh_wrong_msg_fails() {
        let (sk, vk) = keygen(&mut rng());
        let sig = sign(&sk, b"alpha");
        assert!(!verify(&vk, b"beta", &sig));
    }
}
