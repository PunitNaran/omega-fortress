//! omega-tamperd: physical tamper sensor fusion + quorum kill-switch.
//!
//! Four sensor channels feed a quorum: LDR (light), Hall (magnet), piezo
//! (vibration), and a case-open GPIO. When `K` of the channels trip at once,
//! the kill-switch fires: SIGKILL the omega daemons, then `BLKDISCARD` the
//! *detached* LUKS2 header partition so the vault key is destroyed and the disk
//! is unrecoverable.
//!
//! The testable core is the quorum decision + the ordered action plan. The two
//! integration points (marked) are aarch64-only:
//!   * `SCHED_FIFO` priority so the kill-switch beats the OS (libc setpriority).
//!   * the actual `BLKDISCARD` ioctl over the detached header partition.

pub mod gpio;

/// Sensor channel indices. 4 channels, all always present.
pub const CH_LDR: u8 = 0;
pub const CH_HALL: u8 = 1;
pub const CH_PIEZO: u8 = 2;
pub const CH_CASE: u8 = 3;
pub const N_CHANNELS: usize = 4;

/// One ordered kill-switch action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// SIGKILL a running omega daemon (by name, resolved at deploy).
    Sigkill { daemon: &'static str },
    /// BLKDISCARD the detached LUKS2 header partition (destroys the key).
    Blkdiscard { path: String },
    /// Optional full wipe of the vault data partition after the header is gone.
    Wipe { path: String },
}

/// The decision the engine makes each evaluation cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillDecision {
    /// True when the quorum was met and the kill-switch fired.
    pub fired: bool,
    /// Which channels were tripped this cycle.
    pub tripped: Vec<u8>,
    /// The ordered action plan (empty unless `fired`).
    pub actions: Vec<Action>,
}

/// Per-channel anomaly threshold. A channel trips when
/// `|value - baseline| > threshold`. For the boolean case-open channel the
/// baseline is 0.0 and threshold 0.0, so any assertion (value 1.0) trips.
#[derive(Debug, Clone, Copy)]
pub struct Thresholds {
    pub ldr: f64,
    pub hall: f64,
    pub piezo: f64,
    pub case: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            ldr: 0.25,
            hall: 0.25,
            piezo: 0.20,
            case: 0.0,
        }
    }
}

impl Thresholds {
    pub fn get(&self, ch: u8) -> f64 {
        match ch {
            CH_LDR => self.ldr,
            CH_HALL => self.hall,
            CH_PIEZO => self.piezo,
            _ => self.case,
        }
    }
}

/// The tamper engine. Holds baselines and per-channel tripped state.
#[derive(Debug, Clone)]
pub struct TamperEngine {
    pub thresholds: Thresholds,
    /// K-of-N quorum: this many tripped channels fire the kill-switch.
    pub quorum: usize,
    pub baselines: [f64; N_CHANNELS],
    pub tripped: [bool; N_CHANNELS],
    /// Detached LUKS2 header partition (holds the key) — the BLKDISCARD target.
    pub header_partition: String,
    /// Vault data partition, wiped after the header is gone.
    pub data_partition: String,
}

impl TamperEngine {
    pub fn new(quorum: usize, thresholds: Thresholds, header: String, data: String) -> Self {
        assert!(quorum >= 1 && quorum <= N_CHANNELS, "quorum out of range");
        TamperEngine {
            thresholds,
            quorum,
            baselines: [0.0; N_CHANNELS],
            tripped: [false; N_CHANNELS],
            header_partition: header,
            data_partition: data,
        }
    }

    /// Set the baseline for a channel (calibrate on boot with the case closed).
    pub fn set_baseline(&mut self, ch: u8, value: f64) {
        self.baselines[ch as usize] = value;
    }

    /// Evaluate a single reading; returns whether that channel is now tripped.
    /// A channel *recovers* (un-trips) when it returns within threshold.
    pub fn evaluate(&mut self, ch: u8, value: f64) -> bool {
        let tripped = (value - self.baselines[ch as usize]).abs() > self.thresholds.get(ch);
        self.tripped[ch as usize] = tripped;
        tripped
    }

    /// Count tripped channels.
    pub fn tripped_count(&self) -> usize {
        self.tripped.iter().filter(|&&t| t).count()
    }

    /// Run one decision cycle. If the quorum is met, build the ordered action
    /// plan. The plan is the same every time it fires (deterministic), so the
    /// deploy layer can execute it verbatim.
    pub fn decide(&mut self) -> KillDecision {
        let tripped: Vec<u8> = (0..N_CHANNELS)
            .map(|ch| ch as u8)
            .filter(|&ch| self.tripped[ch as usize])
            .collect();
        if tripped.len() >= self.quorum {
            let actions = self.kill_plan();
            return KillDecision {
                fired: true,
                tripped,
                actions,
            };
        }
        KillDecision {
            fired: false,
            tripped,
            actions: Vec::new(),
        }
    }

    /// The ordered kill-switch plan:
    ///   1. SIGKILL each omega daemon (so they stop writing / touching the disk).
    ///   2. BLKDISCARD the *detached* LUKS2 header partition — this is the
    ///      security-critical step: the header holds the key, so discarding it
    ///      makes the data partition cryptographically unrecoverable.
    ///   3. (optional) full wipe of the data partition.
    ///
    /// The detached-header path is a config input; it is NOT the live root
    /// filesystem. `BLKDISCARD` targets it directly (v2.0 Phase 6 requirement).
    fn kill_plan(&self) -> Vec<Action> {
        let mut a = vec![
            Action::Sigkill { daemon: "omega-vaultd" },
            Action::Sigkill { daemon: "omega-entropyd" },
            Action::Sigkill { daemon: "omega-pqcd" },
            Action::Sigkill { daemon: "omega-authd" },
            Action::Sigkill { daemon: "omega-hailod" },
            Action::Sigkill { daemon: "omega-dioded" },
        ];
        a.push(Action::Blkdiscard {
            path: self.header_partition.clone(),
        });
        a.push(Action::Wipe {
            path: self.data_partition.clone(),
        });
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(quorum: usize) -> TamperEngine {
        TamperEngine::new(
            quorum,
            Thresholds::default(),
            "/dev/nvme3n1p1".to_string(), // detached LUKS2 header
            "/dev/nvme3n1p2".to_string(), // data partition
        )
    }

    #[test]
    fn no_trip_no_fire() {
        let mut e = engine(2);
        // All channels at baseline → no trips.
        for ch in 0..N_CHANNELS as u8 {
            e.evaluate(ch, 0.0);
        }
        let d = e.decide();
        assert!(!d.fired, "no tripped channels must not fire");
        assert!(d.actions.is_empty());
    }

    #[test]
    fn quorum_fires_with_ordered_plan() {
        let mut e = engine(2);
        // Trip LDR (big light delta) and Hall (magnet removed).
        e.evaluate(CH_LDR, 1.0); // baseline 0, thr 0.25 → tripped
        e.evaluate(CH_HALL, 0.9); // baseline 0, thr 0.25 → tripped
        let d = e.decide();
        assert!(d.fired, "2 of 2 tripped at quorum 2 must fire");
        assert_eq!(d.tripped.len(), 2);
        // Plan order: SIGKILLs first, then BLKDISCARD header, then Wipe data.
        let n_sigkill = d.actions.iter().filter(|a| matches!(a, Action::Sigkill { .. })).count();
        assert_eq!(n_sigkill, 6, "all six omega daemons are SIGKILLed");
        // The BLKDISCARD must target the detached header partition.
        let blk = d
            .actions
            .iter()
            .find(|a| matches!(a, Action::Blkdiscard { .. }))
            .expect("a BLKDISCARD action is present");
        if let Action::Blkdiscard { path } = blk {
            assert_eq!(path, "/dev/nvme3n1p1");
        }
        // The last action is the data wipe.
        match d.actions.last().unwrap() {
            Action::Wipe { path } => assert_eq!(path, "/dev/nvme3n1p2"),
            _ => panic!("last action must be the data wipe"),
        }
    }

    #[test]
    fn quorum_not_met_does_not_fire() {
        let mut e = engine(3);
        e.evaluate(CH_LDR, 1.0);
        e.evaluate(CH_HALL, 0.9);
        // Only 2 tripped, quorum is 3.
        let d = e.decide();
        assert!(!d.fired, "2 of 3 at quorum 3 must not fire");
        assert!(d.actions.is_empty());
    }

    #[test]
    fn channel_recovers_when_within_threshold() {
        let mut e = engine(1);
        assert!(e.evaluate(CH_LDR, 1.0), "first reading trips");
        assert!(e.tripped[CH_LDR as usize]);
        // Reading returns to baseline → recovers.
        assert!(!e.evaluate(CH_LDR, 0.0), "return to baseline un-trips");
        assert!(!e.tripped[CH_LDR as usize]);
    }

    #[test]
    fn case_open_is_binary() {
        let mut e = engine(1);
        // Case-open channel: baseline 0, threshold 0 → any assertion trips.
        assert!(e.evaluate(CH_CASE, 1.0), "case-open assertion trips");
        assert!(!e.evaluate(CH_CASE, 0.0), "case closed recovers");
    }

    #[test]
    fn plan_is_deterministic_across_fires() {
        let mut a = engine(2);
        a.evaluate(CH_LDR, 1.0);
        a.evaluate(CH_HALL, 0.9);
        let pa = a.decide().actions;
        let mut b = engine(2);
        b.evaluate(CH_LDR, 1.0);
        b.evaluate(CH_HALL, 0.9);
        let pb = b.decide().actions;
        assert_eq!(pa, pb, "the kill plan must be deterministic");
    }
}


