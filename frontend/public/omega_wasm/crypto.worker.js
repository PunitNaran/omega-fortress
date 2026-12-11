// OMEGA-FORTRESS crypto enclave worker (static asset — NOT webpack-bundled).
//
// Loaded by URL from the main thread: new Worker("/omega_wasm/crypto.worker.js").
// This is deliberately a plain script in /public, not a webpack worker import:
// `new Worker(new URL(...))` is the most-fragile path under Next `output:'export'`
// (static export + worker-loader is a known breakage). A hand-rolled static worker
// that imports the wasm-pack `web` glue by URL has zero build coupling and works
// from any static host (nginx, GitHub Pages, file:// with a server).
//
// Protocol (structured clone — Uint8Array crosses the boundary by value):
//   in:  { id: number, fn: string, args: object }
//   out: { id: number, ok: true,  data }        |
//        { id: number, ok: false, error: string }
//
// `fn` is one of the omega_wasm exports. args are named per the .d.ts.
import init, * as omega from "/omega_wasm/omega_wasm.js";

let ready = null;
function ensureReady() {
  if (!ready) ready = init("/omega_wasm/omega_wasm_bg.wasm");
  return ready;
}

// Boundary arg coercion: numbers pass through (n/threshold/len), Uint8Array
// passes through, base64 strings are decoded. This matches the .d.ts where some
// params are bytes and some are numbers (shamir_split(secret,n,threshold), sponge(seed,len)).
function passArg(v) {
  if (typeof v === "number") return v;
  if (v instanceof Uint8Array) return v;
  if (typeof v === "string") {
    const bin = atob(v);
    const a = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
    return a;
  }
  throw new Error("arg must be number, Uint8Array, or base64 string");
}

self.onmessage = async (e) => {
  const { id, fn, args = {} } = e.data;
  try {
    await ensureReady();
    const f = omega[fn];
    if (typeof f !== "function") throw new Error("unknown fn: " + fn);
    const data = f(...Object.values(args).map(passArg));
    self.postMessage({ id, ok: true, data });
  } catch (err) {
    self.postMessage({ id, ok: false, error: String(err && err.message ? err.message : err) });
  }
};
