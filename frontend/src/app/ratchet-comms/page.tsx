"use client";
// Ratchet Comms — the post-quantum *forward* layer: X-Wing HPKE (combine the
// X25519 ECDH shared secret with the ML-KEM-1024 + HQC KEM secrets into one
// combined key) and ML-DSA-87 (FIPS 204) signatures. ENCLAVE-ONLY: ML-DSA is
// an oqs C-lib, so these run against the Pi 5 gateway, not in the WASM bundle.

import { useEffect, useState } from "react";
import { enclave } from "@/lib/enclaveClient";
import KeyInspector from "@/components/keyInspector";
import Icon from "@/components/icon";

import { gwOrigin } from "@/lib/enclaveClient";
const B = gwOrigin().replace(/\/$/, "");

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const b64d = (s: string) => new Uint8Array(atob(s).split("").map((c) => c.charCodeAt(0)));

export default function RatchetCommsPage() {
  const [mode, setMode] = useState<"local" | "enclave">("local");
  const [busy, setBusy] = useState<"" | "xwing" | "falcon">("");
  const [err, setErr] = useState("");
  const [xwing, setXwing] = useState<{ combined_key: string } | null>(null);
  const [falcon, setFalcon] = useState<{ signature: Uint8Array; algorithm: string } | null>(null);

  useEffect(() => {
    setMode(enclave.mode);
    const on = () => setMode(enclave.mode);
    window.addEventListener("omega:mode", on);
    return () => window.removeEventListener("omega:mode", on);
  }, []);

  const needEnclave = mode !== "enclave" || !B;

  async function combineXwing() {
    setBusy("xwing"); setErr("");
    try {
      // Demo: three 32-byte shared-secret material blobs, combined by the gateway.
      const material = (n: number) => b64(new Uint8Array(32).map((_, i) => (i + n) % 256));
      const r = await fetch(`${B}/api/v1/pqc/xwing-combine`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ecdh: material(0), mlkem_ss: material(1), hqc_ss: material(2) }),
      });
      if (!r.ok) throw new Error(`xwing-combine ${r.status}`);
      setXwing(await r.json());
    } catch (e) { setErr(String(e)); }
    setBusy("");
  }

  async function signFalcon() {
    setBusy("falcon"); setErr("");
    try {
      const digest = b64(new Uint8Array(32).map((_, i) => i));
      const r = await fetch(`${B}/api/v1/pqc/sign-falcon`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ digest }),
      });
      if (!r.ok) throw new Error(`sign-falcon ${r.status}`);
      const j = await r.json();
      setFalcon({ signature: b64d(j.signature), algorithm: j.algorithm });
    } catch (e) { setErr(String(e)); }
    setBusy("");
  }

  return (
    <>
      <h1>Ratchet Comms — X-Wing HPKE + ML-DSA</h1>
      {needEnclave ? (
        <div className="badge warn" style={{ marginBottom: ".6rem" }}>
          <Icon name="alert" size={13} /> Enclave required — ML-DSA is an oqs C-lib (not wasm32).
          {B ? " Switch to ENCLAVE above." : " Set NEXT_PUBLIC_PI5_GATEWAY_URL."}
        </div>
      ) : (
        <div className="badge ok" style={{ marginBottom: ".6rem" }}>
          <Icon name="link" size={13} /> ENCLAVE — {B}
        </div>
      )}
      {err && <div className="badge bad" style={{ marginBottom: ".5rem" }}>{err}</div>}

      <div className="grid2">
        <div className="card">
          <h2>X-Wing HPKE combiner</h2>
          <div className="dim">Folds the X25519 ECDH, ML-KEM-1024 and HQC shared secrets into one combined key.</div>
          <div className="row" style={{ marginTop: ".6rem" }}>
            <button className="btn pri" onClick={combineXwing} disabled={busy !== "" || needEnclave}>
              <Icon name="link" size={15} /> {busy === "xwing" ? "…" : "Combine (enclave)"}
            </button>
          </div>
          {xwing && (
            <div className="card" style={{ marginTop: ".6rem" }}>
              <div className="dim">combined key (hex)</div>
              <code className="hex">{xwing.combined_key}</code>
            </div>
          )}
        </div>

        <div className="card">
          <h2>ML-DSA-87 signature (FIPS 204 · Category 5)</h2>
          <div className="dim">Lattice signature — a smaller post-quantum alternative to SLH-DSA.</div>
          <div className="row" style={{ marginTop: ".6rem" }}>
            <button className="btn pri" onClick={signFalcon} disabled={busy !== "" || needEnclave}>
              <Icon name="pen" size={15} /> {busy === "falcon" ? "…" : "Sign (enclave)"}
            </button>
          </div>
          {falcon && (
            <>
              <KeyInspector label={`Signature (${falcon.signature.length}B)`} value={falcon.signature} />
              <div className="dim" style={{ marginTop: ".5rem" }}>algorithm: {falcon.algorithm}</div>
            </>
          )}
        </div>
      </div>
    </>
  );
}
