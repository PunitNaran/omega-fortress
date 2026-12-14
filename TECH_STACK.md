# OMEGA-FORTRESS — Technology Stack & Self-Hosting Inventory

> Complete, version-pinned inventory of every Rust crate, npm package, WASM build
> target, and Pi 5 hardware/OS component in this repository. Reproduce the whole
> system from this file plus `Makefile`, `.env.example`, `Dockerfile`, and
> `.github/workflows/deploy-pages.yml`.

**Build host reference:** `rustc 1.96.0`, `cargo 1.96.0`, `node v22.23.0`, `npm 10.9.8`, `wasm-pack 0.14.0`.
**Workspace:** single Cargo workspace, `resolver = "2"`, edition `2021`, all crates at `version = "0.1.0"`.

---

## 1. Rust workspace (12 crates)

`/home/punit/pi5-omegavault/Cargo.toml` — `[workspace] members` lists all 12 crates below.
Release profile (inherited by every crate): `opt-level=3`, `lto="fat"`, `codegen-units=1`, `panic="abort"`, `strip="symbols"`.

| # | Crate | Type | Security role | Key deps (version) |
|---|-------|------|---------------|--------------------|
| 1 | **omega-proto** | lib | Wire protocol: `OMG3` UDS frame (4B magic ‖ 2B MsgType ‖ 32B CapToken ‖ 8B Seq ‖ 4B len ‖ N B payload ‖ 32B WC-MAC) + WC'86 ring `GF(2⁸)[x]/(x³²+1)` + monotonic replay counter | `sha3 0.10`, `libc 0.2`, `getrandom 0.2`, `zeroize 1` |
| 2 | **omega-entropyd** | lib + bin | **L1** — 5-source entropy pool (BCM2712 `/dev/hwrng`, getrandom, ARM64 jitter, IIO shot-noise, ANU QRNG) + SHA3-512 sponge + CHSH/BB84 QBER quantum gate | `sha3 0.10`, `digest 0.10` |
| 3 | **omega-authd** | lib + bin | **L2** — Argon2id (256 MiB, t4, p4) → scrypt (N=2¹⁷, r8, p1) → HMAC-SHA3-512 cascaded KDF; FIDO2/CTAP2 P-256 ECDSA | `argon2 0.5`, `scrypt 0.10`, `sha2 0.10`, `sha3 0.10`, `hmac 0.12`, `p256 0.13`, `signature 2`, `rand 0.8` |
| 4 | **omega-vaultd** | lib + bin | **L3** — one-time pad (1:1 XOR), multipass fsync shred, Shamir 3-of-5 over `GF(2⁵⁶)` (poly `0x183249e018154a9`) | `rand 0.8` |
| 5 | **omega-pqcd** | lib + bin | **L4/L5/L6/L7** — XChaCha20-Poly1305 (24 B ext nonce) → AES-256-GCM cascade AEAD; triple-hybrid KEM (X25519 + ML-KEM-1024 + HQC-256); SLH-DSA-SHAKE-256s; ML-DSA-87; SHA3-512⊕BLAKE3 dual-digest KDF | `chacha20poly1305 0.10`, `aes-gcm 0.10`, `x25519-dalek 3.0.0` (static_secrets, getrandom), `oqs 0.11` (ml_kem, hqc, ml_dsa), `slh-dsa 0.2.0`, `blake3 1`, `sha2 0.10`, `sha3 0.10`, `hmac 0.12`, `rand 0.8`, `rand_core 0.10`, `zeroize 1`, `generic-array 0.14`, `signature 2` |
| 6 | **omega-hailod** | lib + bin | **L10** — Hailo-8 DFC/HEF accelerator daemon (DLP chaff interleave) | `sha3 0.10`, `digest 0.10`, `rand 0.8` |
| 7 | **omega-dioded** | lib + bin | **L10** — GPIO 14 one-way diode data-exfil path | `rand 0.8` |
| 8 | **omega-tamperd** | lib + bin | **L10** — Blkdiscard / volume-shadow kill-plan (≥2-trip fuse) | `rand 0.8` |
| 9 | **omega-cli** | bin | Operator CLI — drives all 7 daemons over `OMG3` UDS frames | `rand 0.8`, `sha3 0.10`, `digest 0.10`, `zeroize 1` |
| 10 | **omega-ffi** | cdylib + staticlib | **Go cgo bridge** — C ABI over the SOTA crypto; `libomega_ffi.a` links into `iceoryx2bridge/converter/vault/` | (path deps `omega-pqcd`, `omega-vaultd`) |
| 11 | **omega-gatewayd** | bin | **OMEGA-FORTRESS gateway** — axum 0.8 HTTP/WS on `tailscale0:8443`; 15 routes → in-process daemon calls; strict CORS | `axum 0.8` (ws), `tokio 1` (full), `serde 1`, `serde_json 1`, `base64 0.22`, `rand 0.8`, `sha3 0.10`, `blake3 1`, `digest 0.10`, `tracing 0.1`, `tracing-subscriber 0.3` (env-filter), `tower-http 0.6` (cors, trace) |
| 12 | **omega-wasm** | cdylib + rlib | **Browser enclave** — wasm-pack `--target web` bundle; pure-Rust crypto (WC-MAC, OTP, sponge, cascaded KDF, Shamir). C-heavy PQC (oqs) deliberately excluded → stays server-side | `wasm-bindgen 0.2`, `js-sys 0.3`, `getrandom 0.2` (js), `getrandom 0.4` (wasm_js, aliased `getrandom-wasm`), `rand 0.8`, `zeroize 1` + path deps `omega-proto`, `omega-vaultd`, `omega-entropyd`, `omega-authd` |

**Why oqs is server-only:** `oqs` (ML-KEM/HQC/ML-DSA) and `slh-dsa` pull C libraries that
need **emscripten** to compile to `wasm32-unknown-unknown`. They therefore live in the
native `omega-gatewayd`/daemon layer, not the browser bundle. The WASM crate ships the
pure-Rust surface (WC'86, OTP, sponge, Argon2id/scrypt/HMAC KDF, Shamir).

---

## 2. Frontend (Next.js / React)

`/home/punit/pi5-omegavault/frontend/` — App Router, TypeScript, `src/` dir, npm.

| Package | Version (resolved) | Role |
|---------|-------------------|------|
| `next` | **14.2.35** | Framework — 6 App-Router pages (Entropy, Passwords, Cold Vault, PQC Tunnel, Signatures, Pi5 Hardware) |
| `react` | **18.3.1** | UI runtime |
| `react-dom` | **18.3.1** | DOM renderer |
| `typescript` | **5.9.3** | Type safety (`target: es2017`) |
| `eslint` | **8.57.1** | Lint |
| `eslint-config-next` | **14.2.35** | Next lint preset |
| `@types/node` | **20.19.43** | Node types |
| `@types/react` | **18.3.32** | React types |
| `@types/react-dom` | **18.3.7** | React DOM types |

**Security posture (no external fonts/CDN/analytics):**
- CSP: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:`
- `'wasm-unsafe-eval'` is required by the WebWorker+WASM enclave.
- WASM bundle loaded via `initSync` (sync, in-worker) from `crates/omega-wasm/pkg/`.

---

## 3. WASM build target

`crates/omega-wasm/` → `wasm-pack build --target web --release` → `crates/omega-wasm/pkg/`.

| Artifact | Size | Notes |
|----------|------|-------|
| `omega_wasm_bg.wasm` | 82,244 B | The compiled crypto module |
| `omega_wasm.js` | 16,705 B | JS glue + 7 named exports |
| `omega_wasm.d.ts` | 3,730 B | TypeScript declarations |
| `package.json` | 359 B | npm wrapper (name `omega_wasm`) |

**Exported functions (the browser crypto surface):** `entropy_draw(n)`, `wc_mac(k1,k2,msg)`,
`otp_encrypt(msg)`, `otp_decrypt(ct,pad)`, `sponge(seed,len)`, `cascaded_kdf(pass,salt,pepper)`,
`shamir_split(secret,n,threshold)`.

**wasm-opt note:** disabled in `[package.metadata.wasm-pack.profile.release]` (`wasm-opt = false`)
because the bundled binaryen validator rejects the bulk-memory ops rustc emits. The unoptimized
`.wasm` validates and runs; re-enable with a newer binaryen when shrinking matters.

---

## 4. Pi 5 hardware / OS components

| Component | Detail | Layer |
|-----------|--------|-------|
| **SoC** | BCM2712 (Pi 5) — `/dev/hwrng` hardware RNG | L1 entropy |
| **Hailo-8 AI accelerator** | DFC/HEF model inference; `omega-hailod` DLP chaff interleave | L10 |
| **GPIO 14** | One-way diode data-exfil line; `omega-dioded` | L10 |
| **NVMe / eMMC block dev** | `BLKDISCARD` + volume-shadow kill-plan; `omega-tamperd` | L10 |
| **Detached-header LUKS2** | `deploy/provision-luks2.sh` / `deploy/wipe-luks2-header.sh` | L3 cold vault |
| **mlockall / mem pinning** | `mem::pin_memory()` — secrets never paged to swap | L10 side-channel |
| **Tailscale** | `tailscale0:8443` gateway bind (zero-trust mesh) | Gateway transport |
| **OS** | 64-bit Linux (aarch64); `wasm32-unknown-unknown` + `aarch64-unknown-linux-gnu` rustup targets installed | Toolchain |

**rustup targets present:** `aarch64-unknown-linux-gnu`, `wasm32-unknown-unknown`, `x86_64-unknown-linux-gnu`, `aarch64-linux-android`.

---

## 5. Crypto layer → crate map (the 10-layer stack)

| Layer | Primitive | Crate |
|-------|-----------|-------|
| L1 Entropy | BCM2712 hwrng + 4 more sources, SHA3-512 sponge, CHSH/BB84 QBER gate | `omega-entropyd` |
| L2 Auth | Argon2id 256 MiB/t4/p4 → scrypt 2¹⁷/8/1 → HMAC-SHA3-512; FIDO2 P-256 | `omega-authd` |
| L3 Cold | OTP 1:1 XOR, fsync shred, detached-header LUKS2, Shamir 3-of-5 GF(2⁵⁶) | `omega-vaultd` |
| L4 AEAD | XChaCha20-Poly1305 (24 B) → AES-256-GCM cascade | `omega-pqcd` |
| L5 KEM | X25519 + ML-KEM-1024 + HQC-256 triple-hybrid, `Zeroizing` | `omega-pqcd` |
| L6 Sign | SLH-DSA-SHAKE-256s (FIPS 205) + Lamport CHAIN OTS | `omega-pqcd` |
| L7 Hash | SHA3-512 ⊕ dual tagged BLAKE3 (64 B) `kdf64` | `omega-pqcd` |
| L8 MAC | Wegman-Carter over `GF(2⁸)[x]/(x³²+1)`, 256-bit tag | `omega-proto` |
| L9 Shamir | 3-of-5 over `GF(2⁵⁶)`, poly `0x183249e018154a9` | `omega-vaultd` |
| L10 Side-channel | mlockall, Hailo-8 DFC, GPIO 14 diode, Blkdiscard kill-plan | `omega-hailod`/`omega-dioded`/`omega-tamperd` |

---

## 6. One-command reproduction

```bash
cp .env.example .env          # standalone WASM mode (zero backend hardware)
make wasm                     # crates/omega-wasm -> pkg/ (wasm-pack --target web)
make web-build                # next build -> frontend/out/ (static)
make docker                   # multi-stage image with strict CSP headers
```

CI (`.github/workflows/deploy-pages.yml`) runs the Rust + Go KAT suites, builds the
static WASM bundle, and deploys `frontend/out/` to GitHub Pages.
