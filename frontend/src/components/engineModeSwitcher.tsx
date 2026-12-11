"use client";
// Engine Mode Switcher — the spec's local-WASM ↔ Pi-5-enclave toggle.
// Flips the shared enclave's engine at runtime; NO page reload (the client is a
// module-level singleton, so every page sees the switch immediately).
//
// "enclave" is only offered when a gateway URL is configured; otherwise the
// control is a disabled "LOCAL WASM" badge so the UI never implies a dead toggle.
import { enclave, type EngineMode } from "@/lib/enclaveClient";
import { useEffect, useState } from "react";
import Icon from "./icon";

export default function EngineModeSwitcher() {
  const [mode, setMode] = useState<EngineMode>("local");
  const gw = typeof process !== "undefined" ? process.env.NEXT_PUBLIC_PI5_GATEWAY_URL || "" : "";
  const canEnclave = !!gw;

  useEffect(() => {
    const t = enclave.ready();
    t.then((ok) => { if (!ok) setMode("local"); });
    return () => {};
  }, [mode]);

  function pick(m: EngineMode) {
    enclave.setMode(m);
    setMode(m);
  }

  return (
    <div className="engines" role="group" aria-label="crypto engine">
      <button className={mode === "local" ? "chip on" : "chip"} onClick={() => pick("local")} title="Pure-Rust WASM in a WebWorker — zero hardware">
        <Icon name="bolt" size={13} />
        LOCAL WASM
      </button>
      <button
        className={mode === "enclave" ? "chip on warn" : "chip"}
        onClick={() => canEnclave && pick("enclave")}
        disabled={!canEnclave}
        title={canEnclave ? "Pi 5 gateway over TLS — browser holds no key material" : "Set NEXT_PUBLIC_PI5_GATEWAY_URL to enable the enclave engine"}
      >
        <Icon name="chip" size={13} />
        PI5 ENCLAVE
      </button>
    </div>
  );
}
