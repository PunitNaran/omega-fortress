"use client";
// Signatures — three signing schemes, each on the honest engine path:
//   • Wegman-Carter '86 MAC  → DUAL: local WASM `wc_mac` (7-fn bundle) OR enclave route #9.
//   • SLH-DSA-SHAKE-256s      → ENCLAVE-ONLY (slh-dsa C-lib, route #12).
//   • Lamport CHAIN OTS       → ENCLAVE-ONLY (route #13; key burned per call).
// The Engine Mode Switcher (nav) picks the engine; local mode disables the two
// PQC schemes and the dual-hash note, since those primitives are not in the
// browser WASM bundle (oqs C-libs).
//
// ponytail: k1/k2 for WC-MAC are drawn per-call from enclave.entropy(32) in local
// mode (a fresh random key, not a stored one) — the demo's point is the tag, not
// key persistence. Add a key store when the page needs a stable signer identity.

import { useEffect, useState } from "react";
import { enclave } from "@/lib/enclaveClient";
import KeyInspector from "@/components/keyInspector";
import Icon from "@/components/icon";

import { gwOrigin } from "@/lib/enclaveClient";
const B = gwOrigin().replace(/\/$/, "");

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const b64d = (s: string) => new Uint8Array(atob(s).split("").map((c) => c.charCodeAt(0)));

export default function SignaturesPage() {
  const [mode, setMode] = useState<"local" | "enclave">("local");
  const [msg, setMsg] = useState("omega-fortress: sign me quantum-safely");
  const [busy, setBusy] = useState<"" | "wc" | "slh" | "lam">("");
  const [err, setErr] = useState("");
  const [wcTag, setWcTag] = useState<Uint8Array | null>(null);
  const [slh, setSlh] = useState<{ signature: Uint8Array; algorithm: string; verifying_key: Uint8Array } | null>(null);
  const [lam, setLam] = useState<{ signature: string; chains: number; key_burned: boolean; public_roots: string } | null>(null);

  useEffect(() => {
    setMode(enclave.mode);
    const on = () => setMode(enclave.mode);
    window.addEventListener("omega:mode", on);
    return () => window.removeEventListener("omega:mode", on);
  }, []);

  const needEnclave = mode !== "enclave" || !B;

  // ── WC-MAC '86: 256-bit tag over (k1, k2, msg). Dual engine. ──────────────
  // enclave.wcMac routes to the WASM `wc_mac` export in local mode and to
  // POST /api/v1/vault/wcmac in enclave mode — one call, both engines.
  async function wcmac() {
    setBusy("wc"); setErr("");
    try {
      const k1 = await enclave.entropy(32);
      const k2 = await enclave.entropy(32);
      setWcTag(await enclave.wcMac(k1, k2, new TextEncoder().encode(msg)));
    } catch (e) { setErr(String(e)); }
    setBusy("");
  }

  // ── SLH-DSA-SHAKE-256s: sign a 32-byte digest (enclave-only). ─────────────
  async function slhSign() {
    setBusy("slh"); setErr("");
    try {
      const digest = await enclave.entropy(32);
      const r = await fetch(`${B}/api/v1/pqc/sign`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ digest: b64(digest) }),
      });
      if (!r.ok) throw new Error(`sign ${r.status}`);
      const j = await r.json();
      setSlh({ signature: b64d(j.signature), algorithm: j.algorithm, verifying_key: b64d(j.verifying_key) });
    } catch (e) { setErr(String(e)); }
    setBusy("");
  }

  // ── Lamport CHAIN OTS: sign an 8-byte digest, key burned (enclave-only). ──
  async function lamportSign() {
    setBusy("lam"); setErr("");
    try {
      const digest = await enclave.entropy(8);
      const r = await fetch(`${B}/api/v1/pqc/sign-lamport`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ digest: b64(digest) }),
      });
      if (!r.ok) throw new Error(`sign-lamport ${r.status}`);
      const j = await r.json();
      setLam({ signature: j.signature, chains: j.chains, key_burned: j.key_burned, public_roots: j.public_roots });
    } catch (e) { setErr(String(e)); }
    setBusy("");
  }

  return (
    <>
      <h1>Signatures — WC-MAC · SLH-DSA · Lamport</h1>
      {err && <div className="badge bad" style={{ marginBottom: ".5rem" }}>{err}</div>}
      {mode === "local" && (
        <div className="badge warn" style={{ marginBottom: ".6rem" }}>
          <Icon name="alert" size={13} /> Local WASM — SLH-DSA &amp; Lamport are C-libs (oqs); switch to ENCLAVE for them.
        </div>
      )}

      <div className="card">
        <h2>Wegman-Carter &#39;86 universal MAC (256-bit tag)</h2>
        <textarea className="inp" rows={2} value={msg} onChange={(e) => setMsg(e.target.value)} />
        <div className="row" style={{ marginTop: ".6rem" }}>
          <button className="btn pri" onClick={wcmac} disabled={busy === "wc"}>
            <Icon name="pen" size={15} /> {busy === "wc" ? "…" : `MAC (${mode})`}
          </button>
        </div>
        {wcTag && <KeyInspector label={`WC-MAC tag (${wcTag.length * 8}-bit)`} value={wcTag} />}
      </div>

      <div className="grid2">
        <div className="card">
          <h2>SLH-DSA-SHAKE-256s (FIPS 205)</h2>
          <button className="btn pri" onClick={slhSign} disabled={busy === "slh" || needEnclave}>
            <Icon name="pen" size={15} /> {busy === "slh" ? "…" : "Sign digest (enclave)"}
          </button>
          {slh && (
            <>
              <KeyInspector label={`Signature (${slh.signature.length}B)`} value={slh.signature} />
              <KeyInspector label="Verifying key (publish to signers' counters)" value={slh.verifying_key} />
              <div className="dim" style={{ marginTop: ".5rem" }}>algorithm: {slh.algorithm}</div>
            </>
          )}
        </div>
        <div className="card">
          <h2>Lamport CHAIN one-time signature</h2>
          <button className="btn pri" onClick={lamportSign} disabled={busy === "lam" || needEnclave}>
            <Icon name="pen" size={15} /> {busy === "lam" ? "…" : "Sign OTS (enclave)"}
          </button>
          {lam && (
            <div className="card" style={{ marginTop: ".6rem" }}>
              <div className="dim">one-time signature (hex)</div>
              <code className="hex">{lam.signature}</code>
              <div className="dim" style={{ marginTop: ".5rem" }}>public chain roots — the one-time public key</div>
              <code className="hex">{lam.public_roots}</code>
              <div className="dim" style={{ marginTop: ".5rem" }}>
                chains: {lam.chains} · key {lam.key_burned ? "BURNED" : "alive"}
              </div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
