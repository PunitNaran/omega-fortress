"use client";
// OMEGA-FORTRESS enclave client — the single surface every page uses for crypto.
//
// Two engines, one typed API, swappable at runtime without a page reload:
//   mode "local"    → a WebWorker running the pure-Rust omega-wasm bundle (zero hardware).
//   mode "enclave"  → the Pi 5 gateway daemon over NEXT_PUBLIC_PI5_GATEWAY_URL (TLS);
//                      the browser holds no key material.
//
// The worker is a static asset (/omega_wasm/crypto.worker.js), loaded by URL — NOT a
// webpack `new Worker(new URL(...))` import, which is the most-fragile path under Next
// `output:'export'` (static export + worker-loader breaks). A URL worker works from any
// static host (nginx, GitHub Pages) and is the lazy, robust choice.
//
// The API mirrors the omega-wasm .d.ts 1:1 (7 crypto functions), so local and enclave
// paths are interchangeable for a page.

export type EngineMode = "local" | "enclave";

const WORKER_URL = "/omega_wasm/crypto.worker.js";

// SOTA: the gateway is SAME-ORIGIN. Caddy (tls internal) serves this app on 443 and
// reverse-proxies /api/* (incl. the /api/v1/telemetry/stream WebSocket) to the vault
// gateway on 127.0.0.1:8443. So the FE never hardcodes a port: one origin, TLS end to
// end, no mixed-content. The build-time env var is only a dev/SSR fallback.
const BAKED = process.env.NEXT_PUBLIC_PI5_GATEWAY_URL || "";
export function gwOrigin(): string {
  if (typeof window === "undefined") return BAKED;
  const h = window.location.hostname;
  if (!h || h === "localhost" || h === "127.0.0.1") return BAKED;
  return window.location.origin; // same origin — Caddy proxies /api/* to the gateway
}

export interface Enclave {
  readonly mode: EngineMode;
  setMode(m: EngineMode): void;
  kdf(passphrase: Uint8Array, salt: Uint8Array, pepper: Uint8Array): Promise<Uint8Array>;
  entropy(n: number): Promise<Uint8Array>;
  otpEncrypt(msg: Uint8Array): Promise<Uint8Array>;
  otpDecrypt(ct: Uint8Array, pad: Uint8Array): Promise<Uint8Array>;
  shamirSplit(secret: Uint8Array, n: number, threshold: number): Promise<Uint8Array[]>;
  sponge(seed: Uint8Array, len: number): Promise<Uint8Array>;
  wcMac(k1: Uint8Array, k2: Uint8Array, msg: Uint8Array): Promise<Uint8Array>;
  zeroize(): void;
  ready(): Promise<boolean>;
}

function b2s(u: Uint8Array): string { let s = ""; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
function s2b(s: string): Uint8Array { const bin = atob(s); const a = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return a; }

export function createEnclave(): Enclave {
  let mode: EngineMode = "local";
  let worker: Worker | null = null;
  const pending = new Map<number, (r: { data?: unknown; error?: string }) => void>();
  let nextId = 1;

  function localWorker(): Worker | null {
    if (mode !== "local") return null;
    if (!worker) {
      // Module worker: the wasm-pack `web` glue is an ES module (it `export`s), so a
      // classic worker cannot `import` it — `type:'module'` is required.
      worker = new Worker(WORKER_URL, { type: "module" });
      worker.onmessage = (e) => {
        const { id, ok, data, error } = e.data;
        const cb = pending.get(id);
        if (!cb) return;
        pending.delete(id);
        if (ok) cb({ data });
        else cb({ error });
      };
      worker.onerror = () => {
        for (const cb of pending.values()) cb({ error: "worker crashed" });
        pending.clear();
        worker?.terminate();
        worker = null; // next call re-creates a fresh worker
      };
    }
    return worker;
  }

  // `args` is the positional tuple for the named wasm export.
  function callLocal(fn: string, args: unknown[]): Promise<unknown> {
    const w = localWorker();
    if (!w) throw new Error("local engine not active");
    const id = nextId++;
    // Pass positionally through a plain array so the worker's `...Object.values`
    // spreads them in the exact .d.ts order. Resolve the RAW value (not the {data}
    // envelope) and reject on !ok, so page methods' `as Uint8Array` casts are valid.
    return new Promise((resolve, reject) => {
      pending.set(id, (r) => (r.error ? reject(new Error(r.error)) : resolve(r.data)));
      const entry: Record<string, unknown> = {};
      args.forEach((v, i) => { entry["a" + i] = v; });
      w.postMessage({ id, fn, args: entry });
    });
  }

  // ponytail: r.json() is lib.dom-typed Promise<any> (inferred, not an explicit
  // annotation) so no-explicit-any passes; callers read the JSON fields off it.
  async function callEnclave(path: string, body: Record<string, unknown>) {
    if (!gwOrigin()) throw new Error("enclave mode needs NEXT_PUBLIC_PI5_GATEWAY_URL set");
    const r = await fetch(gwOrigin() + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`gateway ${r.status}`);
    return r.json();
  }

  return {
    get mode() { return mode; },
    setMode(m) {
      mode = m;
      if (m === "enclave") {
        // SOTA: reject all in-flight local promises before terminating, so no
        // caller is left awaiting a dead worker.
        for (const cb of pending.values()) cb({ error: "engine switched" });
        pending.clear();
        worker?.terminate();
        worker = null;
      }
      // Broadcast so any already-mounted page (PQC / signatures / hardware) re-reads
      // the engine without a reload — same pattern as zeroize() above.
      window.dispatchEvent(new CustomEvent("omega:mode", { detail: m }));
    },

    async kdf(p, s, pp) {
      if (mode === "local") return (await callLocal("cascaded_kdf", [p, s, pp])) as Uint8Array;
      const j = await callEnclave("/api/v1/auth/derive-kdf", { passphrase: b2s(p), salt: b2s(s), pepper: b2s(pp) });
      return s2b(j.key);
    },
    async entropy(n) {
      if (mode === "local") return (await callLocal("entropy_draw", [n])) as Uint8Array;
      const j = await callEnclave("/api/v1/entropy/draw", { n });
      return s2b(j.data);
    },
    async otpEncrypt(msg) {
      if (mode === "local") return (await callLocal("otp_encrypt", [msg])) as Uint8Array;
      const j = await callEnclave("/api/v1/vault/otp-encrypt", { plaintext: b2s(msg) });
      return s2b(j.ciphertext);
    },
    async otpDecrypt(ct, pad) {
      if (mode === "local") return (await callLocal("otp_decrypt", [ct, pad])) as Uint8Array;
      const j = await callEnclave("/api/v1/vault/otp-decrypt", { ciphertext: b2s(ct), pad: b2s(pad) });
      return s2b(j.plaintext);
    },
    async shamirSplit(secret, n, threshold) {
      if (mode === "local") return (await callLocal("shamir_split", [secret, n, threshold])) as Uint8Array[];
      const j = await callEnclave("/api/v1/vault/shamir-split", { secret: b2s(secret), n, threshold });
      return j.shares as string[] ? (j.shares as string[]).map(s2b) : [];
    },
    async sponge(seed, len) {
      if (mode === "local") return (await callLocal("sponge", [seed, len])) as Uint8Array;
      const j = await callEnclave("/api/v1/entropy/draw", { seed: b2s(seed), n: len });
      return s2b(j.data);
    },
    async wcMac(k1, k2, msg) {
      if (mode === "local") return (await callLocal("wc_mac", [k1, k2, msg])) as Uint8Array;
      const j = await callEnclave("/api/v1/vault/wcmac", { k1: b2s(k1), k2: b2s(k2), msg: b2s(msg) });
      return s2b(j.tag);
    },
    zeroize() {
      // The worker owns the wasm typed arrays; terminating it frees them. Broadcast so
      // any page clears its own React state + session storage in the same tick.
      worker?.terminate();
      worker = null;
      try { sessionStorage.clear(); } catch {}
      window.dispatchEvent(new CustomEvent("omega:zeroize"));
    },
    async ready() {
      if (mode === "local") {
        try { const d = (await callLocal("wc_mac", [new Uint8Array(32), new Uint8Array(32), new Uint8Array([0])])) as Uint8Array; return !!d && d.length === 32; }
        catch { return false; }
      }
      return !!gwOrigin();
    },
  };
}

// Module-level singleton: one worker, one wasm instance, shared by every page.
export const enclave = createEnclave();
