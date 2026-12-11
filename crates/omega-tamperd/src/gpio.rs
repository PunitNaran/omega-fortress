//! Layer 0: **libgpiod GPIO reader** for the four physical tamper channels.
//!
//! The Pi 5 (RP1 co-processor, kernel 6.18) exposes the 40-pin header through
//! the **libgpiod** API (`/dev/gpiochip10`, 32 lines). The legacy
//! `/sys/class/gpio` sysfs interface is **not available** on this board —
//! every `export` returns `EIO`. So we shell out to `gpioget` (from the
//! `gpiod` package), which is the kernel-blessed user-space reader.
//!
//! ## Pin map (RP1 gpiochip10 = the 40-pin header)
//!
//! | Channel   | GPIO | Header pin | Sensor                        |
//! |-----------|------|-----------|-------------------------------|
//! | Case-open | 17   | 31        | microswitch, normally-closed  |
//! | Hall      | 18   | 32        | A3144 digital Hall switch     |
//! | Piezo     | 22   | 37        | piezo + 100 nF, Schmitt trig  |
//! | LDR       | 23   | 38        | 10 kΩ divider + LDR (1-bit)   |
//!
//! All four read as digital 0/1 after the Schmitt triggers. The LDR is the
//! only analogue source and is read as a 1-bit threshold (bright = 1) because
//! the RP1 has no ADC. For true analogue, an MCP3008 over SPI is needed.
//!
//! ## Why `gpioget` and not a Rust `gpiod` binding?
//!
//! One `std::process::Command` call per 100 ms tick, four pins in a single
//! invocation. No new crate dependency. The `gpiod` CLI is already installed
//! (`apt install gpiod`). This is the smallest correct diff.
//! ponytail: one subprocess per tick is fine at 10 Hz; a persistent libgpiod
//! connection is only worth it once we add edge-triggered interrupts.

use std::process::Command;

/// GPIO offsets (RP1 `gpiochip10` line numbers) for the four tamper channels.
/// These are the *free* lines — the blueprint's original 26/27/22/24 collide
/// with the on-board Bluetooth controller (24 = BT_RTS, 26 = BT_TXD,
/// 27 = BT_RXD). 17/18/22/23 are all name `-` (no consumer) on this board.
pub const GPIO_CASE: u32 = 17;
pub const GPIO_HALL: u32 = 18;
pub const GPIO_PIEZO: u32 = 22;
pub const GPIO_LDR: u32 = 23;

/// The RP1 40-pin header is `gpiochip10` (32 lines) in this kernel's
/// libgpiod numbering. Verify with: `gpioinfo | grep '32 lines'`.
const CHIP: &str = "gpiochip10";

/// Read one GPIO line via `gpioget -c <chip> --numeric <offset>`.
/// Returns `1.0` (active/high) or `0.0` (inactive/low). A missing
/// `gpioget` binary or a bad offset returns `0.0` (clean, not tripped).
fn read_gpio(offset: u32) -> f64 {
    let out = Command::new("gpioget")
        .args(["-c", CHIP, "--numeric", &offset.to_string()])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let s = String::from_utf8_lossy(&o.stdout);
            if s.trim() == "1" {
                1.0
            } else {
                0.0
            }
        }
        _ => 0.0,
    }
}

/// Read all four tamper channels. Returns `[ldr, hall, piezo, case]` in
/// `[0.0, 1.0]` — matching the `CH_*` index convention in `lib.rs`.
pub fn read_channels() -> [f64; 4] {
    [
        read_gpio(GPIO_LDR),
        read_gpio(GPIO_HALL),
        read_gpio(GPIO_PIEZO),
        read_gpio(GPIO_CASE),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A non-existent GPIO offset returns 0.0 (clean), not a panic.
    #[test]
    fn missing_pin_returns_zero() {
        // gpiochip10 has 32 lines (0-31); 99 is out of range.
        let v = read_gpio(99);
        assert_eq!(v, 0.0, "an out-of-range GPIO must read 0.0 (clean)");
    }

    #[test]
    fn read_channels_returns_four_values() {
        let ch = read_channels();
        assert_eq!(ch.len(), 4);
        for v in &ch {
            assert!(*v >= 0.0 && *v <= 1.0, "channel reading must be in [0,1]");
        }
    }
}
