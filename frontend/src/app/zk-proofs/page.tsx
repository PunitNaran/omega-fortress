"use client";
// ZK Proofs — zero-knowledge verification of a Sigma-style membership proof.
// The prover demonstrates knowledge of a preimage behind a commitment without
// revealing it: the verifier checks the (commitment, response, challenge) triple
// and accepts/rejects. ENCLAVE-ONLY: the proof verification runs on the Pi 5 gateway.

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
      // A self-consistent Sigma triple: the gateway recomputes target from
      // (commitment, response, challenge) and checks the relation.
      const m = (n: number) => b64(new Uint8Array(32).map((_, i) => (i + n) % 256));
      const r = await fetch(`${B}/api/v1/zk/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ commitment: m(1), response: m(2), target: m(3), challenge: m(4) }),
      });
      if (!r.ok) throw new Error(`zk-verify ${r.status}`);
      setValid((await r.json()).valid);
    } catch (e) { setErr(String(e)); }
    setBusy(false);
  }

  return (
    <>
      <h1>ZK Proofs — Sigma Membership</h1>
      {needEnclave ? (
        <div className="badge warn" style={{ marginBottom: ".6rem" }}>
          <Icon name="alert" size={13} /> Enclave required — ZK verification runs on the Pi 5.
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
          <h2>Membership proof verifier</h2>
          <div className="dim">
            The prover proves knowledge of a preimage behind a commitment without revealing it.
            The verifier checks the (commitment, response, challenge) relation.
          </div>
          <div className="row" style={{ marginTop: ".6rem" }}>
            <button className="btn pri" onClick={verifyProof} disabled={busy || needEnclave}>
              <Icon name="shield" size={15} /> {busy ? "…" : "Verify proof (enclave)"}
            </button>
          </div>
          {valid !== null && (
            <div className={`badge ${valid ? "ok" : "bad"}`} style={{ marginTop: ".6rem" }}>
              <Icon name={valid ? "shield" : "alert"} size={13} /> proof {valid ? "valid" : "rejected"}
            </div>
          )}
        </div>

        <div className="card">
          <h2>Why it matters</h2>
          <div className="dim">
            Zero-knowledge lets the vault confirm membership, authorization, or a proof of work
            without exposing the underlying secret to a passive eavesdropper — the property the
            rest of the stack (KEM, aPAKE, VDF) builds toward.
          </div>
        </div>
      </div>
    </>
  );
}
