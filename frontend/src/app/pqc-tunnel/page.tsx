"use client";
// PQC Tunnel — FrodoKEM-1344 + HQC-256 KEM handshake and the XChaCha20→AES-256-GCM
// cascade seal. ENCLAVE-ONLY: the oqs C-libs (FrodoKEM/HQC/SLH-DSA) cannot compile to
// wasm32-unknown-unknown, so this page must run against the Pi 5 gateway. In LOCAL WASM
// mode the controls are disabled and a note explains why (the Engine Mode Switcher up top
// is the only way to reach this page's real path).
//
// ponytail: this page does the gateway fetch inline (fetch + .json()) rather than adding a
// fetch helper to enclaveClient, because only the PQC routes are enclave-only and the other
// seven enclave methods are already 1:1 WASM. A PqcClient wrapper is the upgrade path if a
// second page needs the same routes.

import { useEffect, useState } from "react";
import { enclave } from "@/lib/enclaveClient";
import KeyInspector from "@/components/keyInspector";
import Icon from "@/components/icon";

import { gwOrigin } from "@/lib/enclaveClient";
const B = gwOrigin().replace(/\/$/, "");

export default function PqcTunnelPage() {
  const [mode, setMode] = useState<"local" | "enclave">("local");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  // KEM handshake result (includes the recipient's public keys — the verification side)
  const [kem, setKem] = useState<{ sender_output: Uint8Array; shared_secret_sha3: string; key_size_bits: number; x25519_pk: Uint8Array; frodo_pk: Uint8Array; hqc_pk: Uint8Array } | null>(null);
  // Cascade seal result
  const [seal, setSeal] = useState<{ blob: Uint8Array; layers: string[] } | null>(null);
  // Message to seal
  const [pt, setPt] = useState("omega-fortress: quantum-safe payload");

  useEffect(() => {
    setMode(enclave.mode);
    // Live-track the engine so the "PI5 ENCLAVE" chip flips this page without a reload.
    const on = () => setMode(enclave.mode);
    window.addEventListener("omega:mode", on);
    return () => window.removeEventListener("omega:mode", on);
  }, []);

  const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
  const b64d = (s: string) => new Uint8Array(atob(s).split("").map((c) => c.charCodeAt(0)));

  const needEnclave = mode !== "enclave" || !B;

  async function kemHandshake() {
    setBusy(true); setErr("");
    try {
      const r = await fetch(`${B}/api/v1/pqc/kem-handshake`, { method: "POST" });
      if (!r.ok) throw new Error(`kem-handshake ${r.status}`);
      const j = await r.json();
      setKem({
        sender_output: b64d(j.sender_output),
        shared_secret_sha3: j.shared_secret_sha3,
        key_size_bits: j.key_size_bits,
        x25519_pk: b64d(j.x25519_pk),
        frodo_pk: b64d(j.frodo_pk),
        hqc_pk: b64d(j.hqc_pk),
      });
    } catch (e) { setErr(String(e)); }
    setBusy(false);
  }

  async function cascadeSeal() {
    setBusy(true); setErr("");
    try {
      const r = await fetch(`${B}/api/v1/pqc/cascade-seal`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ plaintext: b64(new TextEncoder().encode(pt)) }),
      });
      if (!r.ok) throw new Error(`cascade-seal ${r.status}`);
      const j = await r.json();
      setSeal({ blob: b64d(j.blob), layers: j.layers });
    } catch (e) { setErr(String(e)); }
    setBusy(false);
  }

  return (
    <>
      <h1>PQC Tunnel — KEM + Cascade Seal</h1>
      {needEnclave ? (
        <div className="badge warn" style={{ marginBottom: ".6rem" }}>
          <Icon name="alert" size={13} /> Enclave required — FrodoKEM/HQC/SLH-DSA are C-libs (oqs) and cannot be wasm32.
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
          <h2>Hybrid KEM handshake (FrodoKEM-1344 ⊕ HQC-256)</h2>
          <div className="row">
            <button className="btn pri" onClick={kemHandshake} disabled={busy || needEnclave}>
              <Icon name="link" size={15} /> {busy ? "…" : "Handshake (enclave)"}
            </button>
          </div>
          {kem && (
            <>
              <KeyInspector label="Sender output (ciphertext, to recipient)" value={kem.sender_output} />
              <div className="card" style={{ marginTop: ".6rem" }}>
                <div className="dim">Shared secret · SHA3-512 ({kem.key_size_bits}-bit combined)</div>
                <code className="hex">{kem.shared_secret_sha3}</code>
              </div>
              <div className="card" style={{ marginTop: ".6rem" }}>
                <div className="dim">Recipient public keys — the verification side (publish these)</div>
                <KeyInspector label={`X25519 (${kem.x25519_pk.length}B)`} value={kem.x25519_pk} />
                <KeyInspector label={`FrodoKEM-1344 (${kem.frodo_pk.length}B)`} value={kem.frodo_pk} />
                <KeyInspector label={`HQC-256 (${kem.hqc_pk.length}B)`} value={kem.hqc_pk} />
              </div>
            </>
          )}
        </div>

        <div className="card">
          <h2>Cascade seal (XChaCha20 → AES-256-GCM)</h2>
          <textarea className="inp" rows={3} value={pt} onChange={(e) => setPt(e.target.value)} />
          <div className="row" style={{ marginTop: ".6rem" }}>
            <button className="btn pri" onClick={cascadeSeal} disabled={busy || needEnclave}>
              <Icon name="box" size={15} /> {busy ? "…" : "Seal payload (enclave)"}
            </button>
          </div>
          {seal && (
            <>
              <KeyInspector label={`Sealed blob (${seal.layers.length}-layer cascade)`} value={seal.blob} />
              <div className="dim" style={{ marginTop: ".5rem" }}>
                Layers: {seal.layers.join(" → ")}
              </div>
            </>
          )}
        </div>
      </div>
    </>
  );
}
