//! omega-vaultd: master seeds, OTP XOR, WC-MAC, Shamir, pad shredding (scaffold, Phase 2+)
//!
//! Layer 2: `pin_memory()` is the first thing called so the master seeds and
//! Shamir shares are `mlock`ed from the moment they are allocated.

use omega_proto::mem;

fn main() {
    let _ = mem::pin_memory(); // Layer 2: lock master seeds + Shamir shares into RAM
    println!("omega-vaultd: not yet implemented (scaffold)");
}
