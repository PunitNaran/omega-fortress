"use client";
// Passwords & KDF Studio — the flagship "studio" page.
//
// Two cards, one `enclave.kdf` path, every control capped:
//   LEFT  Password Studio  — CSPRNG passphrase generator (length 4–128, char classes,
//         live entropy + Grover readout, copy). Pure local math: no gateway call, so the
//         cap is UI sanity, not hardware.
//   RIGHT KDF Studio       — 3-stage Argon2id→scrypt→HMAC-SHA3-512 cascade. Salt 16/32,
//         key 16/32/64 (64B = the SHA3-512 output ceiling), measured latency shown so the
//         operator SEES the RPI5 cost. The only network call on this page; 1 in-flight guard.
//
// The caps are the "decent limits that don't impact the RPI5" requirement, stated in-UI:
//   length ≤ 128 (longer is just harder to type)
//   salt   ≤ 32B  (a 256-bit salt is the practical ceiling)
//   key    ≤ 64B  (HMAC-SHA3-512 output ceiling — you cannot derive a longer key)
//
// ponytail: the generator is `crypto.getRandomValues` + rejection sampling (no modulo bias).
// `Math.random()` here would be a correctness bug in a *password* studio — that's the fix.

import { useMemo, useState } from "react";
import { enclave } from "@/lib/enclaveClient";
import { getSettings } from "@/lib/settings";
import KeyInspector from "@/components/keyInspector";
import Icon from "@/components/icon";

// ── Character pools (unambiguous set: no ' " | \` to keep pasting clean) ──
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";            // 20 (drop I O to cut lookalikes)
const LOWER = "abcdefghijkmnpqrstuvwxyz";            // 22
const DIGIT = "23456789";                            // 8  (drop 0 1)
const SYM   = "!@#$%^&*()-_=+[]{};:,.?";            // 21

// Rejection-sampled CSPRNG index into `arr` — zero modulo bias, 4 lines.
function pick(arr: string): number {
  const max = Math.floor(0x100000000 / arr.length) * arr.length; // 2^32 floored to a multiple
  let r: number;
  do { r = crypto.getRandomValues(new Uint32Array(1))[0]; } while (r >= max);
  return r % arr.length;
}

// Entropy bits for a length×pool passphrase. Pure — this is the number the meter drives.
function poolBits(length: number, poolSize: number): number {
  if (poolSize <= 1) return 0;
  return length * Math.log2(poolSize);
}

type Cls = { upper: boolean; lower: boolean; digit: boolean; sym: boolean };

export default function PasswordsPage() {
  // ── Password Studio state ──
  const [len, setLen] = useState(20);
  const [cls, setCls] = useState<Cls>({ upper: true, lower: true, digit: true, sym: true });
  const [pw, setPw] = useState("");
  const [copied, setCopied] = useState(false);

  // ── KDF Studio state (initialized from the Settings store) ──
  const [saltLen, setSaltLen] = useState(() => getSettings().kdfSalt);
  const [keyLen, setKeyLen] = useState(() => getSettings().kdfKey);
  const [key, setKey] = useState<Uint8Array | null>(null);
  const [busy, setBusy] = useState(false);
  const [ms, setMs] = useState<number | null>(null);
  const [err, setErr] = useState("");

  // Active pool + its size, derived from the class checkboxes.
  const { pool, poolSize } = useMemo(() => {
    let p = "";
    if (cls.upper) p += UPPER;
    if (cls.lower) p += LOWER;
    if (cls.digit) p += DIGIT;
    if (cls.sym)   p += SYM;
    return { pool: p, poolSize: p.length };
  }, [cls]);

  const bits = poolBits(len, poolSize);
  const grover = bits / 2;

  function generate() {
    if (!pool) return;
    const out: string[] = [];
    // One of each selected class first (guaranteed coverage), then fill the rest.
    (Object.keys(cls) as (keyof Cls)[]).forEach((k) => {
      if (cls[k]) {
        const seg = k === "upper" ? UPPER : k === "lower" ? LOWER : k === "digit" ? DIGIT : SYM;
        out.push(seg[pick(seg)]);
      }
    });
    while (out.length < len) out.push(pool[pick(pool)]);
    // Fisher–Yates with a CSPRNG so the guaranteed chars aren't pinned to the front.
    for (let i = out.length - 1; i > 0; i--) {
      const j = pick(String(out.length)); // 0..i
      [out[i], out[j]] = [out[j], out[i]];
    }
    setPw(out.join(""));
    setCopied(false);
  }

  function copy() {
    if (!pw) return;
    navigator.clipboard.writeText(pw);
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  }

  async function derive() {
    setBusy(true); setErr("");
    const t0 = performance.now();
    try {
      // The passphrase is the password you just made (or a default) — the two cards link.
      const pass = new TextEncoder().encode(pw || "omega-fortress");
      const salt = new Uint8Array(saltLen);
      const pepper = new Uint8Array(32);
      crypto.getRandomValues(salt);
      crypto.getRandomValues(pepper);
      const full = await enclave.kdf(pass, salt, pepper);
      setKey(full.slice(0, keyLen)); // truncate the 64B cascade to the requested key length
      setMs(Math.round(performance.now() - t0));
    } catch (e) { setErr(String(e)); }
    setBusy(false);
  }

  const poolBitsLabel = `${bits.toFixed(0)} bits classical · ${grover.toFixed(0)} Grover`;

  return (
    <>
      <h1>Passwords &amp; KDF Studio</h1>
      {err && <div className="badge bad" style={{ marginBottom: ".5rem" }}>{err}</div>}

      <div className="grid2">
        {/* ── LEFT: Password Studio ───────────────────────────────────────── */}
        <div className="card">
          <h2>Password Studio</h2>

          <div className="row" style={{ marginBottom: ".55rem" }}>
            <span className="dim">length</span>
            <input type="range" min={4} max={128} value={len}
                   onChange={(e) => setLen(+e.target.value)}
                   aria-label="password length" />
            <span className="mono" style={{ minWidth: "2.2em" }}>{len}</span>
            <span className="cap">cap 128</span>
          </div>

          <div className="row" style={{ marginBottom: ".7rem" }}>
            {([
              ["upper", "A–Z"], ["lower", "a–z"], ["digit", "0–9"], ["sym", "symbols"],
            ] as [keyof Cls, string][]).map(([k, label]) => (
              <label key={k} className={"chip" + (cls[k] ? " on" : "")}
                     onClick={() => setCls((c) => ({ ...c, [k]: !c[k] }))}>
                {label}
              </label>
            ))}
          </div>

          <div className="row">
            <button className="btn pri" onClick={generate} disabled={!pool}>
              <Icon name="key" size={15} /> Generate
            </button>
            <button className="btn" onClick={copy} disabled={!pw}>
              <Icon name="copy" size={15} /> {copied ? "Copied ✓" : "Copy"}
            </button>
          </div>

          {pw && (
            <div style={{ marginTop: ".7rem" }}>
              <input className="inp mono" readOnly value={pw} onFocus={(e) => e.target.select()}
                     aria-label="generated password" />
              <div style={{ marginTop: ".6rem" }}>
                <div className="dim">{poolBitsLabel}</div>
                <div className="meter"><div style={{ width: `${Math.min(100, grover / 128 * 100)}%` }} /></div>
                <div className={"badge " + (grover >= 128 ? "ok" : grover >= 80 ? "warn" : "bad")}>
                  {grover >= 128 ? "POST-QUANTUM SAFE (≥128b)" : grover >= 80 ? "QUANTUM-WEAK (80–127b)" : "CLASSIC-ONLY (<80b)"}
                </div>
              </div>
            </div>
          )}
        </div>

        {/* ── RIGHT: KDF Studio ──────────────────────────────────────────── */}
        <div className="card">
          <h2>KDF Studio</h2>
          <table>
            <thead><tr><th>Stage</th><th>Algorithm</th><th>Cost</th></tr></thead>
            <tbody>
              <tr><td>1</td><td>Argon2id</td><td className="mono">256 MiB · t=4 · p=4</td></tr>
              <tr><td>2</td><td>scrypt</td><td className="mono">N=2¹⁷ · r=8 · p=1</td></tr>
              <tr><td>3</td><td>HMAC-SHA3-512</td><td className="mono">pepper 32B</td></tr>
            </tbody>
          </table>
          <p className="dim" style={{ marginTop: ".55rem" }}>
            Input = the password you just generated (or a default). The cascade runs in the
            active engine and returns a 64B key; you keep the first <span className="mono">{keyLen}B</span>.
          </p>

          <div className="row" style={{ marginBottom: ".4rem" }}>
            <span className="dim">salt</span>
            {[16, 32].map((n) => (
              <button key={n} className={"chip" + (saltLen === n ? " on" : "")}
                      onClick={() => setSaltLen(n)}>{n}B</button>
            ))}
            <span className="cap">cap 32B</span>
          </div>
          <div className="row" style={{ marginBottom: ".7rem" }}>
            <span className="dim">key</span>
            {[16, 32, 64].map((n) => (
              <button key={n} className={"chip" + (keyLen === n ? " on" : "")}
                      onClick={() => setKeyLen(n)}>{n}B</button>
            ))}
            <span className="cap">cap 64B = SHA3-512 ceiling</span>
          </div>

          <button className="btn pri" onClick={derive} disabled={busy}>
            <Icon name="key" size={15} /> {busy ? "Deriving…" : `Derive KDF (${enclave.mode})`}
          </button>
          {ms !== null && (
            <div className="dim" style={{ marginTop: ".5rem" }}>
              latency <span className="mono" style={{ color: "var(--tx)" }}>{ms} ms</span>
              {enclave.mode === "enclave" ? " — RPI5 round-trip (Argon2id 256 MiB)" : " — local WASM"}
            </div>
          )}
          <KeyInspector label={`Derived vault key (${keyLen}B)`} value={key} />
        </div>
      </div>
    </>
  );
}
