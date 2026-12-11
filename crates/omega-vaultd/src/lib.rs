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
