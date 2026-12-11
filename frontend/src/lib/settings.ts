// OMEGA-FORTRESS user-configurable defaults, persisted in localStorage.
//
// Each value has a hard cap so cranking it in the UI can't stall the Pi 5:
//   entropy  ≤ 1024 B  (the WASM worker's CSPRNG is O(n); 1 KB is plenty for a pad)
//   shamir-k ≤ 6, shamir-n ≤ 12  (GF(2⁵⁶) field ceiling for the wasm shamir_split)
//   kdf-salt ≤ 32 B     (256-bit salt is the practical ceiling)
//   kdf-key  ≤ 64 B     (HMAC-SHA3-512 output ceiling)
//
// Pages read these at mount for their initial state; changing a value here and
// navigating to a page picks up the new default. No event bus needed — the
// natural React remount-on-navigation is the refresh mechanism.

export interface Settings {
  entropyBytes: number;   // 128 | 256 | 512 | 1024
  shamirK: number;        // 2–6
  shamirN: number;        // 3–12
  kdfSalt: number;        // 16 | 32
  kdfKey: number;         // 16 | 32 | 64
}

const DEFAULTS: Settings = {
  entropyBytes: 256,
  shamirK: 3,
  shamirN: 5,
  kdfSalt: 16,
  kdfKey: 32,
};

const CAPS: Record<keyof Settings, [number, number]> = {
  entropyBytes: [128, 1024],
  shamirK: [2, 6],
  shamirN: [3, 12],
  kdfSalt: [16, 32],
  kdfKey: [16, 64],
};

const KEY = "omega-fortress-settings";

export function getSettings(): Settings {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return { ...DEFAULTS };
    const p = JSON.parse(raw) as Partial<Settings>;
    const s = { ...DEFAULTS, ...p };
    // Clamp every field to its cap — a stale or hand-edited localStorage can't
    // push a value past the ceiling.
    for (const k of Object.keys(s) as (keyof Settings)[]) {
      const [lo, hi] = CAPS[k];
      (s as Record<string, number>)[k] = Math.min(hi, Math.max(lo, s[k]));
    }
    return s;
  } catch {
    return { ...DEFAULTS };
  }
}

export function setSettings(s: Settings): void {
  try { localStorage.setItem(KEY, JSON.stringify(s)); } catch { /* private mode */ }
}

export { DEFAULTS, CAPS };
