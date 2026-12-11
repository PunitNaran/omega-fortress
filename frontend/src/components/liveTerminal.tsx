"use client";
// Live hero terminal: streams real WASM entropy draws into the console mock.
// The hero IS the product — a live entropy readout, not a static screenshot.
// Reuses the enclave client's local engine (pure-Rust omega-wasm, zero hardware),
// so it works on any static host with no gateway. Falls back to WebCrypto if the
// worker isn't up yet (first paint), exactly like the entropy console page.

import { useEffect, useRef, useState } from "react";
import { enclave } from "@/lib/enclaveClient";

const HEX = "0123456789abcdef";
const LINE_BYTES = 16; // 32 hex chars per line — a tidy 4-row readout

function randomHex(n: number): string {
  // WebCrypto fallback (first paint / worker not up).
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return Array.from(a, (b) => HEX[b >> 4] + HEX[b & 15]).join("");
}

export default function LiveTerminal() {
  const [lines, setLines] = useState<string[]>([]);
  const [count, setCount] = useState(0);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    let cancelled = false;

    async function draw() {
      let hex: string;
      try {
        const bytes = await enclave.entropy(LINE_BYTES);
        hex = Array.from(bytes, (b) => HEX[b >> 4] + HEX[b & 15]).join("");
      } catch {
        hex = randomHex(LINE_BYTES); // worker not up yet — WebCrypto
      }
      if (cancelled) return;
      setLines((prev) => [...prev.slice(-3), hex]); // keep 4 rows
      setCount((c) => c + LINE_BYTES);
    }

    draw();
    timer.current = setInterval(draw, 900); // one line per ~second
    return () => {
      cancelled = true;
      if (timer.current) clearInterval(timer.current);
    };
  }, []);

  return (
    <div className="terminal-mock">
      <div className="terminal-header">
        <span className="terminal-dot red" />
        <span className="terminal-dot yellow" />
        <span className="terminal-dot green" />
        <span className="terminal-title">omega — entropy</span>
      </div>
      <div className="terminal-body">
        <div className="terminal-line">
          <span className="terminal-prompt">$</span>
          <span className="terminal-cmd">omega entropy draw --live</span>
        </div>
        {lines.map((l, i) => (
          <div className="terminal-output" key={i} style={{ opacity: 0.5 + i * 0.16 }}>
            {l}
          </div>
        ))}
        <div className="terminal-line" style={{ marginTop: "0.5rem" }}>
          <span className="terminal-prompt">$</span>
          <span className="terminal-cmd" style={{ color: "var(--acc)" }}>
            {count.toLocaleString()} bytes harvested
          </span>
          <span className="terminal-cursor" aria-hidden="true" />
        </div>
      </div>
    </div>
  );
}