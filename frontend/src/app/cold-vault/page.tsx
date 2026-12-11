"use client";
import { useState } from "react";
import { enclave } from "@/lib/enclaveClient";
import { getSettings } from "@/lib/settings";
import KeyInspector from "@/components/keyInspector";
import Icon from "@/components/icon";
import { zeroize } from "@/lib/zeroize";

export default function ColdVaultPage() {
  const [text, setText] = useState("The quick brown fox jumps over the lazy dog.");
  const [ct, setCt] = useState<Uint8Array | null>(null);
  const [pad, setPad] = useState<Uint8Array | null>(null);
  const [shares, setShares] = useState<Uint8Array[]>([]);
  const [k, setK] = useState(() => getSettings().shamirK);
  const [nn, setNn] = useState(() => getSettings().shamirN);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  // OTP: draw the one-time pad from the enclave (WASM worker in local mode),
  // XOR in-page (the "crypto" is 1:1 XOR; the pad is the secret).
  async function otpEncrypt() {
    setBusy(true); setErr("");
    try {
      const msg = new TextEncoder().encode(text);
      const p = await enclave.entropy(msg.length);
      const c = new Uint8Array(msg.length);
      for (let i = 0; i < msg.length; i++) c[i] = msg[i] ^ p[i];
      setCt(c); setPad(p);
    } catch (e) { setErr(String(e)); }
    setBusy(false);
  }

  async function otpDecrypt() {
    if (!ct || !pad) return;
    setBusy(true); setErr("");
    try {
      const pt = await enclave.otpDecrypt(ct, pad);
      const s = new TextDecoder().decode(pt);
      // Shred: zeroize both the pad and the ciphertext.
      zeroize(pad); zeroize(ct);
      setPad(null); setCt(null);
      alert("Decrypted: " + s);
    } catch (e) { setErr(String(e)); }
    setBusy(false);
  }

  // Shamir: route through the enclave (WASM shamir_split in local mode).
  async function shamir() {
    setBusy(true); setErr("");
    try {
      const secret = new TextEncoder().encode(text);
      const result = await enclave.shamirSplit(secret, nn, k);
      setShares(result);
    } catch (e) { setErr(String(e)); }
    setBusy(false);
  }

  return (
    <>
      <h1>Cold Vault — OTP &amp; Shamir Custody</h1>
      {err && <div className="badge bad" style={{ marginBottom: ".5rem" }}>{err}</div>}
      <div className="grid2">
        <div className="card">
          <h2>One-Time Pad encryptor</h2>
          <textarea className="inp" rows={4} value={text} onChange={(e) => setText(e.target.value)} />
          <div className="row" style={{ marginTop: ".6rem" }}>
            <button className="btn pri" onClick={otpEncrypt} disabled={busy}>
              <Icon name="lock" size={15} /> {busy ? "…" : "Encrypt (enclave pad + XOR)"}
            </button>
            <button className="btn" disabled={!ct || busy} onClick={otpDecrypt}>
              Decrypt &amp; shred pad
            </button>
          </div>
          <KeyInspector label="Ciphertext" value={ct} />
          <KeyInspector label="One-time pad (never reused)" value={pad} />
          {pad && (
            <a className="btn" style={{ marginTop: ".4rem" }} download="onetime.pad"
               href={"data:application/octet-stream;base64," + btoa(String.fromCharCode(...pad))}>
              <Icon name="download" size={15} /> onetime.pad
            </a>
          )}
        </div>
        <div className="card">
          <h2>Shamir K-of-N splitter (GF(2⁵⁶))</h2>
          <div className="row" style={{ marginBottom: ".6rem" }}>
            <span className="dim">k</span>
            <input type="number" className="inp" style={{ width: 50 }} min={2} max={nn - 1} value={k}
                   onChange={(e) => setK(Math.min(nn - 1, Math.max(2, +e.target.value)))} />
            <span className="dim">of n</span>
            <input type="number" className="inp" style={{ width: 50 }} min={k + 1} max={12} value={nn}
                   onChange={(e) => setNn(Math.max(k + 1, Math.min(12, +e.target.value)))} />
            <button className="btn pri" onClick={shamir} disabled={busy}>
              <Icon name="key" size={15} /> {busy ? "…" : "Split (enclave)"}
            </button>
          </div>
          {shares.length > 0 && (
            <>
              {shares.map((s, i) => (
                <div key={i} className="row" style={{ marginBottom: ".3rem" }}>
                  <span className="mono dim" style={{ flex: 1 }}>share-{i + 1}</span>
                  <a className="btn" download={`share-${i + 1}.bin`}
                     href={"data:application/octet-stream;base64," + btoa(String.fromCharCode(...s))}>
                    <Icon name="download" size={15} />
                  </a>
                </div>
              ))}
              <div className="dim" style={{ marginTop: ".6rem" }}>
                Any {k} of {nn} shares reconstruct the secret. {k - 1} shares → <span className="badge bad">NO RECOVERY</span>
              </div>
            </>
          )}
        </div>
      </div>
    </>
  );
}
