"use client";
// Settings — the "configurable with decent limits" surface.
//
// One card per setting, each with a range of allowed values (chips, not free
// text) and a visible cap. Values persist to localStorage; the other pages read
// them at mount, so changing a value here and navigating takes effect without a
// reload. The caps are the same ones the studio pages enforce, stated in one
// place so an operator can't set a value the Pi 5 can't take.

import { useState } from "react";
import { getSettings, setSettings, CAPS, type Settings } from "@/lib/settings";
import Icon from "@/components/icon";

const ROWS: {
  key: keyof Settings;
  label: string;
  opts: number[];
  hint: string;
}[] = [
  { key: "entropyBytes", label: "Entropy draw size", opts: [128, 256, 512, 1024],
    hint: "Bytes per Raw Draw / Shannon sample. Cap 1024B — the WASM CSPRNG is O(n)." },
  { key: "shamirK", label: "Shamir threshold k", opts: [2, 3, 4, 5, 6],
    hint: "Minimum shares to reconstruct. Cap 6 (GF(2⁵⁶) wasm ceiling)." },
  { key: "shamirN", label: "Shamir share count n", opts: [3, 4, 5, 6, 8, 10, 12],
    hint: "Total shares. Cap 12, must be ≥ k+1." },
  { key: "kdfSalt", label: "KDF salt length", opts: [16, 32],
    hint: "Bytes of CSPRNG salt. Cap 32B (256-bit salt is the practical ceiling)." },
  { key: "kdfKey", label: "KDF key length", opts: [16, 32, 64],
    hint: "Derived key bytes. Cap 64B = HMAC-SHA3-512 output ceiling." },
];

export default function SettingsPage() {
  const [s, setS] = useState<Settings>(() => getSettings());

  function update(key: keyof Settings, val: number) {
    const next = { ...s, [key]: val } as Settings;
    // Keep k ≤ n−1 invariant.
    if (key === "shamirK") next.shamirN = Math.max(next.shamirN, val + 1);
    if (key === "shamirN") next.shamirK = Math.min(next.shamirK, val - 1);
    setS(next);
    setSettings(next);
  }

  return (
    <>
      <h1>Settings</h1>
      <p className="dim" style={{ marginBottom: "1rem" }}>
        Configurable defaults for the studio pages. Every value is capped so a heavy
        setting can&#39;t stall the RPI 5 or the WASM worker — the cap is the ceiling, not a
        suggestion. Changes apply on your next visit to a page.
      </p>

      {ROWS.map((row) => {
        const [lo, hi] = CAPS[row.key];
        const cur = s[row.key];
        const opts = row.opts.filter((o) => o >= lo && o <= hi);
        return (
          <div key={row.key} className="card">
            <h2>{row.label}</h2>
            <div className="row">
              {opts.map((o) => (
                <button key={o}
                        className={"chip" + (cur === o ? " on" : "")}
                        onClick={() => update(row.key, o)}>
                  {o}{row.key === "entropyBytes" || row.key === "kdfSalt" || row.key === "kdfKey" ? "B" : ""}
                </button>
              ))}
              <span className="cap">cap {hi}{row.key === "entropyBytes" || row.key === "kdfSalt" || row.key === "kdfKey" ? "B" : ""}</span>
            </div>
            <p className="dim" style={{ marginTop: ".55rem" }}>{row.hint}</p>
          </div>
        );
      })}

      <div className="row" style={{ marginTop: ".2rem" }}>
        <button className="btn" onClick={() => {
          const d = { entropyBytes: 256, shamirK: 3, shamirN: 5, kdfSalt: 16, kdfKey: 32 };
          setS(d); setSettings(d);
        }}>
          <Icon name="power" size={15} /> Reset to defaults
        </button>
      </div>
    </>
  );
}
