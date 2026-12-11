"use client";
// SecurityBadge — threat-model status line. Reads the active engine and shows
// which trust boundary is in force. Purely informational: the real enforcement is
// in the worker/gateway, not the badge, so this is the one component with zero
// state of its own (it polls the singleton's `mode` on a short interval).
import { enclave } from "@/lib/enclaveClient";
import { useEffect, useState } from "react";
import Icon from "./icon";

export default function SecurityBadge() {
  const [mode, setMode] = useState<string>("local");
  const [ready, setReady] = useState<boolean>(false);

  useEffect(() => {
    const tick = async () => {
      setMode(enclave.mode);
      setReady(await enclave.ready());
    };
    tick();
    const t = setInterval(tick, 1000);
    return () => clearInterval(t);
  }, []);

  const local = mode === "local";
  const ok = local ? ready : true; // enclave "ready" = gateway URL present (see client)

  return (
    <span
      className={"badge " + (ok ? "ok" : "warn")}
      title={
        local
          ? "Pure-Rust WASM in a WebWorker. Key material never leaves the page; zeroised on route leave."
          : "Pi 5 gateway over Tailscale mutual-TLS. The browser holds no key material; the enclave does."
      }
    >
      <Icon name={local ? "lock" : "chip"} size={13} />
      {local ? (ok ? "LOCAL WASM · ZERO-TRUST" : "LOCAL WASM · LOADING") : "RPI5 ENCLAVE · NO KEYS IN BROWSER"}
    </span>
  );
}
