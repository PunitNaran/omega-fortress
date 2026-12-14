"use client";
// ZK Proofs — zero-knowledge verification of a Schnorr membership proof over
// Curve25519. The prover demonstrates knowledge of a secret scalar x (public
// key X = x·G) without revealing it: the verifier checks z·G == R + c·X.
// ENCLAVE-ONLY: the proof verification runs on the Pi 5 gateway.

import { useEffect, useState } from "react";
import { enclave } from "@/lib/enclaveClient";
import Icon from "@/components/icon";

import { gwOrigin } from "@/lib/enclaveClient";
const B = gwOrigin().replace(/\/$/, "");

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));

export default function ZkProofsPage() {
  const [mode, setMode] = useState<"local" | "enclave">("local");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [valid, setValid] = useState<boolean | null>(null);

  useEffect(() => {
    setMode(enclave.mode);
    const on = () => setMode(enclave.mode);
    window.addEventListener("omega:mode", on);
    return () => window.removeEventListener("omega:mode", on);
  }, []);

  const needEnclave = mode !== "enclave" || !B;

  async function verifyProof() {
    setBusy(true); setErr(""); setValid(null);
    try {
      // A Schnorr proof quadruple (R, z, X, target). The gateway recomputes the
      // Fiat–Shamir challenge c = H(R‖X‖target) and checks z·G == R + c·X.
      // Demo values: these are NOT a real proof (random bytes won't satisfy
      // the curve equation), so the gateway will correctly return valid:false.
      const m = (n: number) => b64(new Uint8Array(32).map((_, i) => (i + n) % 256));
      const r = await fetch(`${B}/api/v1/zk/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ commitment: m(1), response: m(2), public_key: m(3), target: m(4) }),
      });
      if (!r.ok) throw new Error(`zk-verify ${r.status}`);
      setValid((await r.json()).valid);
    } catch (e) { setErr(String(e)); }
    setBusy(false);
  }

  return (
    <>
      <h1>ZK Proofs — Schnorr over Curve25519</h1>
      {needEnclave ? (
        <div className="badge warn" style={{ marginBottom: ".6rem" }}>
          <Icon name="alert" size={13} /> Enclave required — proof verification runs on the Pi 5 gateway.
          {B ? " Switch to ENCLAVE above." : " Set NEXT_PUBLIC_PI5_GATEWAY_URL."}
        </div>
      ) : (
        <div className="badge ok" style={{ marginBottom: ".6rem" }}>
          <Icon name="link" size={13} /> ENCLAVE — {B}
        </div>
      )}
      {err && <div className="badge bad" style={{ marginBottom: ".5rem" }}>{err}</div>}

      <div className="card">
        <h2>Custodian membership proof</h2>
        <div className="dim">
          A Schnorr identification protocol: the prover shows knowledge of a secret
          scalar x (public key X = x·G) by proving z·G == R + c·X, where
          R = r·G is a fresh commitment and c = H(R‖X‖target) is the Fiat–Shamir
          challenge. Zero-knowledge: z reveals nothing about x. Knowledge-sound
          under the discrete-log assumption.
        </div>
        <div className="row" style={{ marginTop: ".6rem" }}>
          <button className="btn pri" onClick={verifyProof} disabled={busy || needEnclave}>
            <Icon name="shield" size={15} /> {busy ? "…" : "Verify proof (enclave)"}
          </button>
        </div>
        {valid !== null && (
          <div className={valid ? "badge ok" : "badge bad"} style={{ marginTop: ".6rem" }}>
            <Icon name={valid ? "shield" : "alert"} size={13} />
            {valid ? "Proof valid — prover knows the secret" : "Proof invalid — relation does not hold"}
          </div>
        )}
      </div>
    </>
  );
}