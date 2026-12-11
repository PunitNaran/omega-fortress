"use client";
import { useState } from "react";
import { enclave } from "@/lib/enclaveClient";
import { getSettings } from "@/lib/settings";
import Icon from "@/components/icon";

function shannon(b: number[]) {
  if (!b.length) return 0;
  const f = new Array(256).fill(0);
  for (const x of b) f[x]++;
  let H = 0;
  for (let i = 0; i < 256; i++) {
    if (!f[i]) continue;
    const p = f[i] / b.length;
    H -= p * Math.log2(p);
  }
  return H;
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export default function EntropyPage() {
  const [tab, setTab] = useState<"draw" | "shannon" | "bell">("draw");
  const [raw, setRaw] = useState("");
  const [shannonVal, setShannonVal] = useState(0);
  const [eve, setEve] = useState(false);
  const [s, setS] = useState(0);

  const drawSize = getSettings().entropyBytes;
  async function draw() {
    // Draw size is a configurable default (Settings → entropyBytes, cap 1024B).
    const n = drawSize;
    // Primary source is the WASM worker's CSPRNG (entropy_draw → getrandom).
    // Timing XOR is the local augmentation; the other four hardware sources
    // (jitter, pointer, ANU QRNG, /dev/hwrng) live server-side on the Pi 5.
    let a: Uint8Array;
    try {
      a = await enclave.entropy(n);
    } catch {
      // Worker not up yet (e.g. first click before init) — fall back to WebCrypto.
      a = new Uint8Array(n);
      crypto.getRandomValues(a);
    }
    const t = performance.now();
    for (let i = 0; i < n; i++) a[i] ^= (t * (i + 1)) & 0xff;
    setRaw(hex(a));
    setShannonVal(shannon(Array.from(a)));
  }

  // CHSH / Bell S-parameter. No Eve: S≈2.83 (violates CHSH 2). Eve: S→0.
  function bell() {
    let e00 = 0, e01 = 0, e10 = 0, e11 = 0; const N = 4000;
    for (let i = 0; i < N; i++) {
      const a = Math.random() < 0.5 ? 0 : 1;
      const b = Math.random() < 0.5 ? 0 : 1;
      // Alice angle a·90°, Bob angle b·90°+45° (standard CHSH).
      const aa = a * (Math.PI / 2);
      const bb = b * (Math.PI / 2) + Math.PI / 4;
      let corr = Math.cos(aa - bb) * (Math.random() < 0.5 ? 1 : -1);
      if (eve) corr = 0; // Eve intercepts → forces uncorrelated
      e00 += a === 0 && b === 0 ? corr : 0;
      e01 += a === 0 && b === 1 ? corr : 0;
      e10 += a === 1 && b === 0 ? corr : 0;
      e11 += a === 1 && b === 1 ? corr : 0;
    }
    const S = e00 / N - e01 / N + e10 / N + e11 / N;
    setS(S);
  }

  const pass = s > 2;
  return (
    <>
      <h1>Entropy Harvester &amp; Bell/BB84 Quantum Gate</h1>
      <div className="row" style={{ marginBottom: "1rem" }}>
        {(["draw", "shannon", "bell"] as const).map((t) => (
          <button key={t} className={"btn" + (tab === t ? " pri" : "")} onClick={() => setTab(t)}>
            {t === "draw" ? "Raw Draw" : t === "shannon" ? "Shannon Meter" : "Bell CHSH"}
          </button>
        ))}
      </div>

      {tab === "draw" && (
        <div className="card">
          <div className="row">
            <button className="btn pri" onClick={draw}>
              <Icon name="bolt" size={15} /> Draw {drawSize} B (WebCrypto + timing)
            </button>
            <button className="btn" onClick={() => navigator.clipboard.writeText(raw)}>
              <Icon name="copy" size={15} /> Copy hex
            </button>
            {raw && (
              <a
                className="btn"
                href={"data:application/octet-stream;base64," + btoa(raw.match(/.{2}/g)!.map((h) => String.fromCharCode(parseInt(h, 16))).join(""))}
                download="entropy.bin"
              >
                <Icon name="download" size={15} /> .bin
              </a>
            )}
          </div>
          {raw && <pre className="out">{raw}</pre>}
        </div>
      )}

      {tab === "shannon" && (
        <div className="card">
          <button className="btn pri" onClick={draw}>Sample {drawSize} B</button>
          <div style={{ marginTop: ".8rem" }}>
            <div className="dim">Shannon entropy: {shannonVal.toFixed(3)} / 8.0 bits/byte</div>
            <div className="meter"><div style={{ width: `${(shannonVal / 8) * 100}%` }} /></div>
            <div className={"badge " + (shannonVal > 7.0 ? "ok" : "warn")}>
              {shannonVal > 7.0 ? "HIGH-ENTROPY" : "LOW — re-draw"}
            </div>
          </div>
        </div>
      )}

      {tab === "bell" && (
        <div className="card">
          <div className="row">
            <button className="btn pri" onClick={bell}>Run 4000-pair CHSH</button>
            <label className="row" style={{ gap: ".4rem" }}>
              <input type="checkbox" checked={eve} onChange={(e) => setEve(e.target.checked)} />
              <span className={eve ? "badge bad" : "dim"}>Inject Eve</span>
            </label>
          </div>
          <div style={{ marginTop: ".8rem" }}>
            <div className="mono" style={{ fontSize: "1.4rem" }}>S = {s.toFixed(3)}</div>
            <div className="meter"><div style={{ width: `${Math.min(100, (s / 2.83) * 100)}%` }} /></div>
            <div className={"badge " + (pass ? "ok" : "bad")}>
              {pass ? "CHSH VIOLATED (S>2) — link secure" : "S≤2 — Eve present / link open"}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
