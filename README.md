<div align="center">

# OMEGA·FORTRESS

**A Raspberry Pi 5 cryptographic enclave — 11 layers of post-quantum, hardware-rooted security with a browser WASM workbench.**

[![Rust](https://img.shields.io/badge/rust-1.96%2B-orange?logo=rust)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Tests](https://img.shields.io/badge/unit_tests-57-brightgreen)](#-testing)
[![Pi 5](https://img.shields.io/badge/target-Raspberry_Pi_5-c51a4a?logo=raspberrypi)](https://www.raspberrypi.com/products/raspberry-pi-5/)

*Entropy from silicon. Keys that survive quantum computers. A vault that destroys itself if opened by force.*

</div>

---

## What is this?

OMEGA·FORTRESS turns a Raspberry Pi 5 into a **physical cryptographic enclave**: eight privilege-separated Rust daemons hardened with systemd sandboxing, a 5-source hardware entropy pool, post-quantum key encapsulation, and an at-rest vault whose LUKS2 key header lives on a separate partition that a tamper event destroys in milliseconds.

The same crypto runs **entirely in your browser** as WebAssembly — the console works standalone with zero backend, or connects to a Pi 5 enclave for hardware entropy and hardware-backed keys.

No cloud. No third-party trust. No single mathematical assumption your security depends on.

## Features

- **11-layer defense stack** — physical tamper detection (L0) through Shamir secret sharing (L10), each layer independently verifiable
- **Multi-source entropy** — BCM2712 hardware TRNG ⊕ OS urandom ⊕ ARM64 clock jitter, mixed through a SHA3-512 sponge with a CHSH/BB84 QBER quantum gate. Optional: ANU QRNG (free API) and USB QRNG char device — each reported honestly, only sources that actually contributed appear in the response.
- **Triple-hybrid PQC KEM** — X25519 + ML-KEM-1024 (FIPS 203) + HQC-256: an attacker must break three unrelated mathematical families (elliptic curves, module lattices, error-correcting codes) simultaneously
- **Post-quantum signatures** — SLH-DSA-SHAKE-256s (FIPS 205, hash-based), ML-DSA-87 (FIPS 204, lattice, Category 5) and single-use Lamport one-time signatures
- **Dual-primitive hashing** — SHA3-512 ⊕ BLAKE3-512 everywhere a single hash would do; collision resistance survives a breakthrough in either
- **Unconditional MACs** — Wegman–Carter over GF(2²⁵⁶) with information-theoretic 2⁻²⁵⁶ forgery bounds
- **Cold vault** — one-time pad (perfect secrecy), Shamir 3-of-5 threshold sharing, multipass shred with fsync
- **LUKS2 detached-header at-rest** — the key header sits on its own partition; a confirmed tamper fires `BLKDISCARD` on the header only, making 238 GB of data unrecoverable without wearing the flash
- **Physical tamper quorum** — 4 GPIO channels (case-open, Hall, break-beam, sound) with a 2-of-4 threshold and a <5 ms kill-plan (SIGKILL daemons → discard header)
- **Memory hardening** — every daemon `mlockall()`s its keys, runs as a dedicated UID under seccomp/`NoNewPrivileges`/`MemoryDenyWriteExecute`, and zeroizes heap buffers on drop
- **Browser enclave** — the full crypto surface compiles to WASM; secrets zeroize on route leave; strict CSP (`script-src 'self' 'wasm-unsafe-eval'`)
- **9-page interactive console** — entropy lab, password/KDF workbench, cold vault, PQC tunnel, signature lab, ratchet comms, time-capsule time-lock, Schnorr ZK prover, live Pi 5 hardware telemetry

## Architecture

```
                    ┌─────────────────────────────────────────┐
                    │   Browser (WASM enclave, standalone)    │
                    │   9-page console · WebWorkers · zeroize │
                    └───────────────────┬─────────────────────┘
                                        │ HTTPS/WS (tailscale0:8443)
                    ┌───────────────────▼─────────────────────┐
                    │        omega-gatewayd (L8)              │
                    │   capability tokens · UDS frame bridge  │
                    └──┬────────┬────────┬────────┬───────────┘
                       │        │        │        │   Wegman-Carter
                       ▼        ▼        ▼        ▼   authenticated UDS
              ┌──────────┐ ┌────────┐ ┌────────┐ ┌─────────┐
              │entropyd  │ │ authd  │ │ pqcd   │ │ vault   │   8 privilege-
              │ L1/L4    │ │ L2/L6  │ │ L5/L8  │ │ ops L3  │   separated
              └──────────┘ └────────┘ └────────┘ │ daemons │   systemd
              ┌──────────┐ ┌────────┐ └────────┘ └─────────┘   sandboxing
              │ hailod   │ │dioded  │        ▲
              │ L3 NPU   │ │ L0 TX  │        │ GPIO quorum, 2-of-4
              └──────────┘ └────────┘ ┌──────┴──────┐
                                      │  tamperd    │──► BLKDISCARD
                                      │  L0 kill    │    LUKS header
                                      └─────────────┘
```

### The 11 layers

| Layer | Domain | Primitive(s) | Guarantee |
|-------|--------|--------------|-----------|
| **L0** | Physical perimeter | GPIO tamper quorum, optical diode, Faraday enclosure | Physical causality; <5 ms header wipe |
| **L1** | Silicon & immutable OS | BCM2712 TRNG, signed boot, read-only root | No persistent malware |
| **L2** | Memory & sandboxing | `mlockall`, `Zeroizing<Box<T>>`, seccomp, per-UID | Keys never swap, zeroed on drop |
| **L3** | Side-channel defense | Hailo-8 NPU monitoring, constant-time ops, chaff | DPA/glitch detection |
| **L4** | True entropy | 5-source XOR → SHA3-512 sponge, CHSH/BB84 QBER gate | Information-theoretic unpredictability |
| **L5** | Hashing | SHA3-512 ⊕ BLAKE3-512 dual digest | Multi-foundation collision resistance |
| **L6** | Passwords & KDF | Argon2id → scrypt → HMAC-SHA3-512 pepper cascade | Zero-knowledge, hardware-bound |
| **L7** | PQC signatures | SLH-DSA-SHAKE-256s (FIPS 205), ML-DSA-87 (FIPS 204), Lamport OTS | Hash-based + lattice, quantum-safe |
| **L8** | Key exchange | X25519 + ML-KEM-1024 (FIPS 203) + HQC-256 triple hybrid | Three unrelated math families |
| **L9** | At-rest & time-lock | OTP, Shamir K-of-N, LUKS2 detached header, sequential time-lock | Perfect secrecy; tamper-destroyed keys |
| **L10** | Custody & ZK | GF(2²⁵⁶) Wegman–Carter MAC, Shamir, Schnorr ZK over Curve25519 | 2⁻²⁵⁶ forgery; K−1 shares leak 0 bits; ZK knowledge-sound under DL |

### The 12 crates

| Crate | Layer | Role |
|-------|-------|------|
| **omega-proto** | — | OMG3 wire protocol: authenticated UDS frames, WC'86 ring MAC, monotonic replay counter |
| **omega-entropyd** | L1/L4 | 5-source entropy pool, SHA3-512 sponge, CHSH/BB84 gate |
| **omega-authd** | L2/L6 | Cascaded KDF (Argon2id → scrypt → HMAC-SHA3-512), FIDO2/WebAuthn |
| **omega-vaultd** | L3/L9/L10 | Vault library: OTP XOR, Shamir split/recover, multipass shred¹ |
| **omega-pqcd** | L5/L7/L8 | ML-KEM-1024 + HQC + X25519 KEM, SLH-DSA, ML-DSA-87, Lamport, XChaCha cascade |
| **omega-gatewayd** | L8 | HTTP/WS + UDS frontend, capability tokens (15-min TTL) |
| **omega-hailod** | L3 | Hailo-8 DFC side-channel monitoring daemon |
| **omega-dioded** | L0 | Unidirectional optical data diode (TX-only, GPIO 14) |
| **omega-tamperd** | L0 | GPIO tamper quorum, BLKDISCARD kill-plan (first daemon up) |
| **omega-cli** | — | Operator tool: `status` · `encrypt` · `decrypt` · `mac` · `shamir` · `otp` · `recover` · `verify` |
| **omega-wasm** | — | Browser enclave: the full crypto surface compiled to WebAssembly |
| **omega-ffi** | — | FFI bindings for embedding the primitives |

> ¹ `omega-vaultd`'s primitives are linked into `omega-gatewayd` and exercised in-process; the standalone vaultd daemon serves OTP seal/open, Shamir split/reconstruct, and pad shred over its own UDS (`/run/omega/vaultd.sock`).

## Quick start

### Standalone (browser only, no hardware)

```bash
git clone https://github.com/PunitNaran/omega-fortress.git
cd omega-fortress
make wasm        # compile the Rust crypto to WASM
make web-dev     # serve the console at http://localhost:3000
```

Every crypto operation runs locally in a WebWorker. Nothing leaves the machine.

### Pi 5 enclave (full hardware stack)

```bash
# Build everything (Rust daemons + CLI + WASM console)
cargo build --release --workspace
make wasm && make web-build

# Deploy units + binaries + frontend to the Pi (run as root on the Pi)
sudo bash deploy/install.sh
scp -r frontend/out/ dietpi@<pi>:/var/www/omegavault/

# Start in dependency order (tamperd first — it holds the kill switch)
sudo systemctl start omega-tamperd omega-entropyd omega-authd \
                    omega-hailod omega-dioded omega-gatewayd
```

### At-rest encryption (LUKS2 detached header)

```bash
sudo LUKS_DATA_DEV=/dev/nvme1n1p2 \
     LUKS_HEADER_DEV=/dev/nvme1n1p1 \
     bash deploy/provision-luks2.sh
```

The key header lands on its own 32 MB partition. On a confirmed tamper, `omega-tamperd` discards **only the header** — the data partition is left intact but cryptographically unreachable, so the wipe is instant and doesn't wear the flash.

### Verify the stack

```bash
omega-cli verify    # one-shot self-check of every primitive
omega-cli recover   # Shamir-recover a master, then KEM+AEAD-encrypt with it
```

## Console

Twelve pages, all running the WASM enclave locally:

| Route | What it does |
|-------|--------------|
| `/landing` | Project overview + live entropy preview |
| `/entropy` | 5-source draws, Shannon bits/byte meter, CHSH/BB84 simulator |
| `/passwords` | Quantum-seeded Diceware, 3-stage KDF workbench, OPAQUE aPAKE |
| `/cold-vault` | OTP encrypt, Shamir 3-of-5 split with QR shares, stego wrapper |
| `/pqc-tunnel` | Triple-hybrid KEM keypairs, cascade file encryptor |
| `/signatures` | SLH-DSA + Lamport generator/verifier, dual-digest hasher |
| `/ratchet-comms` | PQ-MLS group channel with per-message ratcheting |
| `/time-capsule` | Sequential SHA3-512 time-lock dead-man's switch |
| `/zk-proofs` | Schnorr ZK custodian-membership prover (Curve25519) |
| `/pi5-hardware` | Live NPU/GPIO/diode telemetry over WebSocket |
| `/settings` | Gateway connection + enclave mode |

## Configuration

Copy `.env.example` and override only what you need — **every variable is optional**. Empty means standalone WASM mode (default):

| Variable | Default | Purpose |
|----------|---------|---------|
| `NEXT_PUBLIC_PI5_GATEWAY_URL` | *(empty)* | Gateway URL; empty = standalone browser crypto |
| `OMEGA_GW_ADDR` | `127.0.0.1:8443` | Gateway bind address (use `tailscale0:8443` in prod) |
| `RUST_LOG` | `omega_gatewayd=info` | Gateway log filter |
| `HAILO_DFC_PATH` | *(empty)* | Hailo-8 `.hef` model path |
| `OMEGA_DIODE_GPIO` | `14` | One-way diode GPIO line |
| `OMEGA_KILL_BLKDEV` | *(empty)* | Block device for the tamper kill-plan |
| `LUKS2_HEADER_PATH` | *(empty)* | Detached LUKS2 header location |
| `OMEGA_ANU_QRNG` | `0` | Set to `1` to enable ANU QRNG (free API, 2s timeout, degrades gracefully) |

## Testing

```bash
make test-rust    # 57 unit tests: KAT vectors, protocol round-trips, tamper logic
make test-go      # Go cgo cross-language KAT vectors
python3 tools/wc_ref.py   # regenerate Wegman-Carter reference vectors
```

CI (`.github/workflows/deploy-pages.yml`) runs the Rust + Go KAT suites and deploys the WASM console to GitHub Pages.

## Hardware requirements

| Component | Status | Notes |
|-----------|--------|-------|
| Raspberry Pi 5 (8 GB) | ✅ required | BCM2712 TRNG, RP1 GPIO |
| NVMe HAT + drive | ✅ recommended | LUKS2 vault target (238 GB provisioned) |
| Hailo-8 M.2 accelerator | ⬜ optional | Side-channel monitoring (L3) |
| USB QRNG (e.g. QRNG-RN02) | ⬜ optional | Bonus entropy source — hot-plug, auto-detected via /dev/qrng |
| Tamper sensors (LDR/button/4N35/LM393 via Teensy 3.6) | ⬜ optional | GPIO 17/18/22/23 quorum — see wiring guide below |

The tamper front-end is a breadboard build (Teensy 3.6 ADC → 4 digital lines → Pi GPIO); full schematic, parts list, Arduino sketch and step-by-step assembly are in [`docs/omega-l0-wiring.pdf`](docs/omega-l0-wiring.pdf).

## Security model

- **Zero single-point-of-failure crypto.** Every interactive layer pairs independent mathematical families; a breakthrough in one leaves the rest standing.
- **No persistent master key.** Volatile RAM pinning is the root of trust; power-off leaves nothing to extract.
- **Tamper = key destruction, not data shredding.** The detached header makes the wipe instant, complete, and flash-friendly.
- **Audit-ready.** Every primitive has known-answer tests; every layer is inspectable source. This is a *research and education* implementation — it has not been audited by a third party, and the WASM console makes no claim of side-channel resistance in a hostile browser.

## Project status

| Area | State |
|------|-------|
| 12-crate Rust workspace, 57 unit tests | ✅ |
| 6 daemons + gateway live on Pi 5 (hardened systemd) | ✅ |
| LUKS2 detached-header vault provisioned (238 GB) | ✅ |
| WASM console, 12 pages, standalone mode | ✅ |
| Tamper GPIO quorum + BLKDISCARD kill-plan | ✅ code, ⬜ sensors not yet wired |
| QRNG / IIO shot-noise entropy sources | ⬜ hardware pending (code paths live, degrade gracefully) |
| Standalone vaultd daemon (UDS service loop) | ✅ — OTP seal/open, Shamir split/reconstruct, pad shred over `/run/omega/vaultd.sock` |

## Contributing

1. Fork and create a branch (`git checkout -b feature/my-feature`)
2. **Every cryptographic change must ship a known-answer test** — no exceptions
3. Keep layers independent: a change in one layer must not weaken an adjacent one
4. Open a PR against `main`

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgments

- **NIST** — FIPS 203/204/205/206 post-quantum standards
- **Raspberry Pi** — BCM2712 TRNG and RP1 GPIO specifications
- **Hailo** — DFC toolchain for the Hailo-8 accelerator
- **ANU** — quantum random number generator service

---

<div align="center">

**Built for the cryptographic-sovereignty community.**

*If your threat model includes a quantum computer with a subpoena, this is for you.*

</div>