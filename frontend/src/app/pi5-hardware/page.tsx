"use client";
// Pi 5 Hardware — the physical enclave's live readout. ENCLAVE-ONLY by nature:
// the browser cannot see the Pi 5's NPU temp / mlockall / GPIO tamper line, so this
// page opens a WebSocket to the gateway's /api/v1/telemetry/stream (route 17) and
// renders each 100 ms frame. No gateway (or local WASM mode) → an honest
// "enclave required" note, never a fabricated number.
//
// The daemon's telemetry frame is the single source of truth for what we show —
// the schema below mirrors crates/omega-gatewayd/src/routes.rs:telemetry_loop 1:1.
// (The current daemon emits 0.0 placeholders on the sensor fields: the L0 GPIO/sysfs
// sensor reader is a separate, not-yet-wired gap. The wire protocol here is real.)
//
// ponytail: one long-lived WS, auto-reconnect on close (2 s backoff). If the daemon
// gains a /telemetry/snapshot GET, swap the WebSocket for a poll — the render is
// already frame-shaped and stays identical.

import { useEffect, useRef, useState } from "react";
import { enclave, gwOrigin } from "@/lib/enclaveClient";
import Icon from "@/components/icon";
const B = gwOrigin().replace(/\/$/, "");
const WS_URL = (B || "").replace(/^https/, "wss").replace(/^http/, "ws") + "/api/v1/telemetry/stream";

type Tele = {
  tick: number;
  elapsed_ms: number;
  hailo0: { pmic_anomaly_score: number; temp_c: number; tops: number };
  hailo1: { dlp_rate: number; chaff_rate: number; temp_c: number };
  mlockall: boolean;
  gpio_tamper: string;
};

function Stat({ label, value, sub, tone }: { label: string; value: string; sub?: string; tone?: "ok" | "warn" | "bad" }) {
  return (
    <div className="card stat">
      <div className="dim">{label}</div>
      <div className="mono val" data-tone={tone}>{value}</div>
      {sub && <div className="dim" style={{ fontSize: ".72rem" }}>{sub}</div>}
    </div>
  );
}

export default function Pi5HardwarePage() {
  const [mode, setMode] = useState<"local" | "enclave">("local");
  const [t, setT] = useState<Tele | null>(null);
  const [down, setDown] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    setMode(enclave.mode);
    const on = () => setMode(enclave.mode);
    window.addEventListener("omega:mode", on);
    return () => window.removeEventListener("omega:mode", on);
  }, []);
  const needEnclave = mode !== "enclave" || !WS_URL;

  useEffect(() => {
    if (needEnclave) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | null = null;
    function connect() {
      if (!alive) return;
      const ws = new WebSocket(WS_URL);
      wsRef.current = ws;
      ws.onopen = () => setDown(false);
      ws.onmessage = (e) => {
        try { setT(JSON.parse(e.data as string) as Tele); setDown(false); } catch { /* non-frame ping */ }
      };
      ws.onclose = () => { if (alive) { setDown(true); timer = setTimeout(connect, 2000); } };
      ws.onerror = () => { if (alive) setDown(true); };
    }
    connect();
    return () => { alive = false; wsRef.current?.close(); if (timer) clearTimeout(timer); };
  }, [needEnclave]);

  if (needEnclave) {
    return (
      <>
        <h1>Pi 5 Hardware — Enclave Readout</h1>
        <div className="badge warn">
          <Icon name="alert" size={13} /> Enclave required — the Pi 5&#39;s NPU temp, mlockall and GPIO tamper line are
          only visible over the gateway&#39;s live telemetry stream. {B ? "Switch to ENCLAVE above." : "Set NEXT_PUBLIC_PI5_GATEWAY_URL."}
        </div>
      </>
    );
  }

  const h = t;
  return (
    <>
      <h1>Pi 5 Hardware — Enclave Readout</h1>
      <div className={"badge " + (down || !h ? "warn" : "ok") + " mono"} style={{ marginBottom: ".6rem" }}>
        <Icon name={down || !h ? "alert" : "radio"} size={13} /> {down || !h ? "CONNECTING…" : `LIVE · ${B}`}
        {h && <span className="dim"> (tick {h.tick}, {h.elapsed_ms} ms)</span>}
      </div>

      <div className="grid3">
        <Stat
          label="Hailo-0 NPU"
          value={h ? h.hailo0.temp_c.toFixed(1) + " °C" : "—"}
          sub={h ? h.hailo0.tops.toFixed(1) + " TOPS · PMIC " + h.hailo0.pmic_anomaly_score.toFixed(2) : "inference core 0"}
          tone={h ? (h.hailo0.temp_c > 75 ? "bad" : h.hailo0.temp_c > 60 ? "warn" : "ok") : undefined}
        />
        <Stat
          label="Hailo-1 NPU"
          value={h ? h.hailo1.temp_c.toFixed(1) + " °C" : "—"}
          sub={h ? h.hailo1.dlp_rate.toFixed(2) + " DLP · " + h.hailo1.chaff_rate.toFixed(2) + " chaff" : "inference core 1"}
          tone={h ? (h.hailo1.temp_c > 75 ? "bad" : h.hailo1.temp_c > 60 ? "warn" : "ok") : undefined}
        />
        <Stat
          label="Memory pin (mlockall)"
          value={h ? (h.mlockall ? "LOCKED" : "UNLOCKED") : "—"}
          sub="key pages pinned in RAM (L10)"
          tone={h ? (h.mlockall ? "ok" : "bad") : undefined}
        />
      </div>

      <div className="grid3" style={{ marginTop: ".6rem" }}>
        <Stat
          label="GPIO tamper line"
          value={h ? h.gpio_tamper.toUpperCase() : "—"}
          sub="seal integrity contact"
          tone={h ? (h.gpio_tamper === "ok" ? "ok" : "bad") : undefined}
        />
        <Stat
          label="Telemetry stream"
          value={h ? "10 Hz" : "—"}
          sub={h ? `frame ${h.tick} · ${h.elapsed_ms} ms up` : "100 ms cadence"}
          tone={h ? "ok" : "warn"}
        />
        <Stat
          label="Uptime"
          value={h ? Math.floor(h.elapsed_ms / 60000) + " m" : "—"}
          sub="stream session"
          tone="ok"
        />
      </div>
    </>
  );
}
