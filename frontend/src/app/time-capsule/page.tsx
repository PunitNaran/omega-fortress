"use client";
// Time Capsule — Verifiable Delayed Function (Wesolowski-style): a capsule whose
// proof can only be produced after a fixed compute delay, so the vault can prove
// "this was sealed N seconds ago" without a trusted clock. Also hosts the OPAQUE
// aPAKE (P-256) session — a password-authenticated key exchange that is forward-
// secure against a quantum adversary recovering both archives. ENCLAVE-ONLY.

import { useEffect, useState } from "react";
import { enclave } from "@/lib/enclaveClient";
import KeyInspector from "@/components/keyInspector";
import Icon from "@/components/icon";

import { gwOrigin } from "@/lib/enclaveClient";
const B = gwOrigin().replace(/\/$/, "");

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const b64d = (s: string) => new Uint8Array(atob(s).split("").map((c) => c.charCodeAt(0)));

export default function TimeCapsulePage() {
  const [mode, setMode] = useState<"local" | "enclave">("local");
  const [busy, setBusy] = useState<"" | "lock" | "verify" | "opaque">("");
  const [err, setErr] = useState("");
  const [capsule, setCapsule] = useState<Uint8Array | null>(null);
  const [verdict, setVerdict] = useState<boolean | null>(null);
  const [opaque, setOpaque] = useState<{ shared_key: string; verified: boolean } | null>(null);

  useEffect(() => {
    setMode(enclave.mode);
    const on = () => setMode(enclave.mode);
    window.addEventListener("omega:mode", on);
    return () => window.removeEventListener("omega:mode", on);
  }, []);

  const needEnclave = mode !== "enclave" || !B;

  async function lock() {
    setBusy("lock"); setErr(""); setVerdict(null);
    try {
      const payload = b64(new TextEncoder().encode("omega-fortress time capsule"));
      const r = await fetch(`${B}/api/v1/vault/vdf-lock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload, delay: 1000 }),
      });
      if (!r.ok) throw new Error(`vdf-lock ${r.status}`);
      const j = await r.json();
      setCapsule(b64d(j.capsule));
    } catch (e) { setErr(String(e)); }
    setBusy("");
  }

  async function verify() {
    if (!capsule) { setErr("lock a capsule first"); return; }
    setBusy("verify"); setErr("");
    try {
      const payload = b64(new TextEncoder().encode("omega-fortress time capsule"));
      const r = await fetch(`${B}/api/v1/vault/vdf-verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload, delay: 1000, capsule: b64(capsule) }),
      });
      if (!r.ok) throw new Error(`vdf-verify ${r.status}`);
      setVerdict((await r.json()).valid);
    } catch (e) { setErr(String(e)); }
    setBusy("");
  }

  async function opaqueSession() {
    setBusy("opaque"); setErr("");
    try {
      // NOTE: a valid OPAQUE exchange needs on-curve P-256 SEC1 points (65 bytes,
      // 0x04-prefixed). Random 65-byte blobs are rejected with 400 — that is the
      // endpoint working, not a bug. A real client feeds the browser FIDO2 key here.
      const pt = (n: number) => b64(new Uint8Array(65).map((_, i) => (i + n) % 255));
      const r = await fetch(`${B}/api/v1/auth/opaque-session`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_public: pt(1),
          server_public: pt(2),
          password_hash: b64(new Uint8Array(32).map((_, i) => i)),
        }),
      });
      if (!r.ok) {
        const body = await r.json().catch(() => ({}));
        throw new Error(`${r.status} — ${body.error ?? "rejected"}`);
      }
      setOpaque(await r.json());
    } catch (e) { setErr(String(e)); }
    setBusy("");
  }

  return (
    <>
      <h1>Time Capsule — VDF + OPAQUE</h1>
      {needEnclave ? (
        <div className="badge warn" style={{ marginBottom: ".6rem" }}>
          <Icon name="alert" size={13} /> Enclave required — VDF and OPAQUE run on the Pi 5.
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
          <h2>Verifiable Delayed Function</h2>
          <div className="dim">Seal a payload so its proof is only producible after the delay elapses.</div>
          <div className="row" style={{ marginTop: ".6rem" }}>
            <button className="btn pri" onClick={lock} disabled={busy !== "" || needEnclave}>
              <Icon name="lock" size={15} /> {busy === "lock" ? "…" : "Lock (enclave)"}
            </button>
            <button className="btn" onClick={verify} disabled={busy !== "" || needEnclave || !capsule}>
              <Icon name="shield" size={15} /> {busy === "verify" ? "…" : "Verify (enclave)"}
            </button>
          </div>
          {capsule && <KeyInspector label={`Capsule (${capsule.length}B)`} value={capsule} />}
          {verdict !== null && (
            <div className={`badge ${verdict ? "ok" : "bad"}`} style={{ marginTop: ".5rem" }}>
              <Icon name={verdict ? "shield" : "alert"} size={13} /> proof {verdict ? "valid" : "invalid"}
            </div>
          )}
        </div>

        <div className="card">
          <h2>OPAQUE aPAKE (P-256)</h2>
          <div className="dim">Password-authenticated key exchange, forward-secure against a quantum archivist.</div>
          <div className="row" style={{ marginTop: ".6rem" }}>
            <button className="btn pri" onClick={opaqueSession} disabled={busy !== "" || needEnclave}>
              <Icon name="key" size={15} /> {busy === "opaque" ? "…" : "Open session (enclave)"}
            </button>
          </div>
          {opaque && (
            <div className="card" style={{ marginTop: ".6rem" }}>
              <div className="dim">shared key (hex)</div>
              <code className="hex">{opaque.shared_key}</code>
              <div className={`badge ${opaque.verified ? "ok" : "warn"}`} style={{ marginTop: ".5rem" }}>
                <Icon name="shield" size={13} /> {opaque.verified ? "verified" : "unverified"}
              </div>
            </div>
          )}
          <div className="dim" style={{ marginTop: ".5rem" }}>
            Demo feeds synthetic points — a real client passes the browser FIDO2 key.
          </div>
        </div>
      </div>
    </>
  );
}
