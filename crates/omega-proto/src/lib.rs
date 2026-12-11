//! `omega-proto`: the single shared IPC layer for all PI5-OMEGA-VAULT daemons.
//!
//! Two things live here and *only* here, so every daemon authenticates IPC
//! through one code path:
//!
//! - `ring`   — Wegman-Carter '86 over GF(2^8)[x]/(x^16+1)
//! - `frame`  — length-prefixed, WC-tagged binary frames for UDS
//!
//! No daemon re-implements the MAC or the framing; they import this crate.

pub mod frame;
pub mod mem;
pub mod ring;
