//! Layer 4: **quantum link gate** — Bell CHSH + BB84 QBER verifier.
//!
//! Two independent, pure-Rust checks that gate the entropy pool when a
//! quantum (or quantum-simulated) channel is present:
//!
//!   * **CHSH Bell `S` parameter** — for a set of correlated measurement
//!     outcomes `a_i, b_i ∈ {±1}` from Alice and Bob, the CHSH `S` value is
//!     `S = E00 + E01 + E10 − E11`, where `Eab` is the correlation
//!     `⟨a_i^x b_i^y⟩`. Quantum mechanics allows `S` up to
//!     `2√2 ≈ 2.828` (Tsirelson bound); local hidden-variable theory caps it
//!     at `2.0`. The gate **passes** when `S > 2.0` (a genuine quantum
//!     correlation is present) and **fails** at `S ≤ 2.0` (the channel is
//!     classical / decohered / eavesdropped).
//!
//!   * **BB84 QBER** — the quantum bit error rate is the fraction of
//!     sifted-key bits that differ between Alice and Bob. The gate **passes**
//!     when `QBER ≤ 11%` (the threshold above which a full-information
//!     eavesdropper is detectable and the key is discarded) and **fails**
//!     above it.
//!
//! Both are the *verifier* side: they consume pre-collected measurement
//! outcomes (which a real QRNG service or a BB84 link would produce) and
//! return a pass/fail verdict. The actual quantum hardware is out of scope
//! for this crate — this is the decision logic the pool consults.

/// The CHSH `S` threshold. Local (classical) bound is 2.0; a real quantum
/// channel reaches up to 2√2 ≈ 2.828. We pass strictly above 2.0.
pub const CHSH_S_CLASSICAL_BOUND: f64 = 2.0;
/// The Tsirelson (quantum) upper bound — a sanity cap for the `S` value.
/// This is the *nearest `f64` to `2√2 = 2.8284271247461901`* (written as a
/// literal because `f64::sqrt` is not `const`). Precision matters: a shorter
/// decimal like `2.8284271` truncates *below* `2√2`, so a real maximally
/// entangled channel (S = 2√2) would be rejected as "unphysical".
pub const CHSH_S_TSIRELSON: f64 = 2.8284271247461901;
/// The BB84 QBER acceptance threshold (11% = 0.11).
pub const BB84_QBER_MAX: f64 = 0.11;

/// Result of a CHSH test over one batch of correlated outcomes.
pub struct ChshVerdict {
    pub s: f64,
    pub passed: bool,
}

/// Compute the CHSH `S` parameter from four correlation expectations.
///
/// `e00, e01, e10, e11` are the `⟨a b⟩` expectations for the four
/// measurement-setting pairs. `S = e00 + e01 + e10 − e11`.
///
/// Returns a verdict: `passed` is `true` iff `S > 2.0` (quantum) and
/// `S <= 2.828` (within the Tsirelson bound, i.e. physically realisable).
pub fn chsh_verdict(e00: f64, e01: f64, e10: f64, e11: f64) -> ChshVerdict {
    let s = e00 + e01 + e10 - e11;
    // A real quantum channel sits in (2.0, 2.828]. Anything <= 2.0 is
    // classical; anything > 2.828 is unphysical (measurement noise / a bad
    // source) and is also rejected.
    let passed = s > CHSH_S_CLASSICAL_BOUND && s <= CHSH_S_TSIRELSON + 1e-9;
    ChshVerdict { s, passed }
}

/// Compute the CHSH `S` directly from raw correlated outcomes.
///
/// `a[i]` and `b[i]` are per-trial outcomes in `{-1, +1}` (Alice's and Bob's
/// measurement results for the *same* setting pair). This is the
/// `E = mean(a*b)` estimator for one setting; the caller supplies four such
/// arrays (one per setting) and we average.
pub fn chsh_from_outcomes(
    e00: &[i8],
    e01: &[i8],
    e10: &[i8],
    e11: &[i8],
) -> ChshVerdict {
    fn corr(a: &[i8], b: &[i8]) -> f64 {
        let n = a.len().min(b.len());
        if n == 0 {
            return 0.0;
        }
        let s: i64 = (0..n).map(|i| a[i] as i64 * b[i] as i64).sum();
        s as f64 / n as f64
    }
    chsh_verdict(corr(e00, e00), corr(e01, e01), corr(e10, e10), corr(e11, e11))
}

/// BB84 QBER verdict: `passed` iff `qber <= 0.11`.
pub struct QberVerdict {
    pub qber: f64,
    pub passed: bool,
}

/// Compute the QBER from `n_total` sifted bits and `n_mismatched` of them
/// differing. Returns a verdict.
pub fn qber_verdict(n_total: u64, n_mismatched: u64) -> QberVerdict {
    assert!(n_mismatched <= n_total, "mismatched > total");
    let qber = if n_total == 0 {
        1.0 // no bits = total failure
    } else {
        n_mismatched as f64 / n_total as f64
    };
    QberVerdict {
        qber,
        passed: qber <= BB84_QBER_MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A maximally-entangled pair measured in the right bases gives
    /// `E00 = E01 = E10 = E11 = 1/√2` for the optimal CHSH settings, so
    /// `S = 4/√2 = 2√2 ≈ 2.828` — the Tsirelson bound.
    #[test]
    fn chsh_tsirelson_bound_passes() {
        let e = 1.0f64 / 2.0f64.sqrt();
        let v = chsh_verdict(e, e, e, -e); // the -E11 term: S = 3e + e = 4e
        assert!(
            (v.s - 2.8284).abs() < 1e-3,
            "S should be ~2.828, got {}",
            v.s
        );
        assert!(v.passed, "Tsirelson S must pass the quantum gate");
    }

    #[test]
    fn chsh_classical_bound_fails() {
        // A purely classical source caps S at 2.0 exactly → must NOT pass.
        let v = chsh_verdict(1.0, 0.0, 0.0, 1.0); // S = 1 + 0 + 0 - 1 = 0
        assert!(!v.passed);
        // And a source at exactly the classical bound (S=2.0) also fails
        // (strictly > 2.0 required).
        let v2 = chsh_verdict(1.0, 1.0, 0.0, 0.0); // S = 2.0
        assert!(!v2.passed, "S == 2.0 is the classical bound, must not pass");
    }

    #[test]
    fn chsh_unphysical_over_bound_fails() {
        // S > 2.828 is unphysical (measurement noise / bad source) → reject.
        let v = chsh_verdict(1.5, 1.5, 1.5, -1.5); // S = 6.0
        assert!(!v.passed, "S above the Tsirelson bound must be rejected");
    }

    #[test]
    fn qber_below_threshold_passes() {
        let v = qber_verdict(1000, 50); // 5% QBER
        assert!((v.qber - 0.05).abs() < 1e-9);
        assert!(v.passed, "5% QBER is well under the 11% gate");
    }

    #[test]
    fn qber_at_threshold_passes() {
        let v = qber_verdict(1000, 110); // exactly 11%
        assert!(v.passed, "QBER <= 11% must pass (boundary included)");
    }

    #[test]
    fn qber_above_threshold_fails() {
        let v = qber_verdict(1000, 111); // 11.1%
        assert!(!v.passed, "QBER > 11% must fail the quantum gate");
    }

    #[test]
    fn qber_empty_fails() {
        let v = qber_verdict(0, 0);
        assert!(!v.passed, "no sifted bits = total failure");
    }
}
