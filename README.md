# OMEGA-FORTRESS

**Pi 5 Cryptographic Enclave — 10-Layer Post-Quantum Security Stack**

A production-grade cryptographic security system built for Raspberry Pi 5, combining hardware entropy, post-quantum cryptography, and browser-based WASM enclaves. Designed for researchers, security professionals, and privacy advocates who need cryptographic sovereignty.

---

## 🎯 What Is This?

OMEGA-FORTRESS is a **10-layer security stack** that transforms a Raspberry Pi 5 into a cryptographic enclave:

- **Hardware Entropy** — BCM2712 hardware RNG, ARM64 jitter, IIO shot-noise, ANU QRNG → SHA3-512 sponge
- **Post-Quantum Crypto** — X25519 + FrodoKEM-1344 + HQC-256 triple-hybrid KEM, SLH-DSA-SHAKE-256s signatures
- **Browser Enclave** — WebAssembly crypto runs entirely in-browser, zeroized on route leave
- **Cold Vault** — One-time pad, Shamir 3-of-5 secret sharing, LUKS2 detached-header containers
- **Side-Channel Defense** — mlockall pinning, Hailo-8 DFC accelerator, GPIO one-way diode, Blkdiscard kill-plan

**Use it for:** Cryptographic research, security audits, education, or building sovereign infrastructure.

---

## 🚀 Quick Start

### Prerequisites

- Raspberry Pi 5 (8GB+ recommended)
- Rust 1.96+ and Cargo
- Node.js 22+ and npm
- wasm-pack 0.14+
- Python 3.11+ with `uv`

### Build from Source

```bash
# Clone the repository
git clone https://github.com/PunitNaran/omega-fortress.git
cd omega-fortress

# Build WASM bundle (browser enclave)
make wasm

# Build frontend (Next.js static export)
make web-build

# Build Rust crates (CLI + daemons)
cargo build --release --workspace
```

### Deploy to Pi 5

```bash
# Copy frontend to Pi 5
scp -r frontend/out/ dietpi@YOUR_PI_IP:/var/www/omegavault/

# Copy CLI + daemons
scp target/release/omega-cli target/release/omega-*-d dietpi@YOUR_PI_IP:/usr/local/bin/

# Start daemons
ssh dietpi@YOUR_PI_IP
sudo systemctl start omega-entropyd omega-authd omega-vaultd
```

### Access the Console

Open `http://YOUR_PI_IP/` in your browser. The console provides:

- **Entropy** — Draw randomness, verify Shannon entropy, test CHSH/Bell inequalities
- **PQC Tunnel** — Post-quantum key exchange and encrypted messaging
- **Cold Vault** — Encrypt, split, and seal secrets
- **Signatures** — SLH-DSA signing and verification
- **ZK Proofs** — Zero-knowledge proof generation
- **Time Capsule** — Time-locked encryption
- **Ratchet Comms** — Double-ratchet messaging protocol

---

## 📚 Documentation

- **[TECH_STACK.md](TECH_STACK.md)** — Complete version-pinned inventory of every dependency
- **[deploy/](deploy/)** — systemd services, nginx config, LUKS provisioning scripts
- **[crates/](crates/)** — 12 Rust crates (see below)

---

## 🏗️ Architecture

### 12 Rust Crates

| Crate | Role | Key Features |
|-------|------|--------------|
| **omega-proto** | Wire protocol | OMG2 UDS frame, WC'86 ring MAC |
| **omega-entropyd** | L1 — Entropy | 5-source pool, SHA3-512 sponge, CHSH/BB84 gate |
| **omega-authd** | L2 — Auth | Argon2id → scrypt → HMAC-SHA3-512 cascade, FIDO2 |
| **omega-vaultd** | L3 — Vault | One-time pad, Shamir 3-of-5, multipass shred |
| **omega-pqcd** | L4-L7 — PQC | X25519+FrodoKEM+HQC KEM, SLH-DSA signatures |
| **omega-gatewayd** | L8 — Gateway | UDS/HTTPS frontend, capability tokens |
| **omega-hailod** | L9 — Hailo | Hailo-8 DFC accelerator integration |
| **omega-tamperd** | L10 — Tamper | GPIO monitoring, Blkdiscard kill-plan |
| **omega-cli** | CLI | Command-line interface for all operations |
| **omega-wasm** | WASM | Browser enclave (WebAssembly) |
| **omega-ffi** | FFI | Foreign function interface bindings |

### Security Layers

```
L1  Entropy      Hardware RNG + jitter + QRNG → SHA3-512
L2  Auth         Argon2id → scrypt → HMAC-SHA3-512 cascade
L3  Vault        One-time pad + Shamir 3-of-5 + LUKS2
L4  KEM          X25519 + FrodoKEM-1344 + HQC-256 (triple-hybrid)
L5  Signatures   SLH-DSA-SHAKE-256s (hash-based, quantum-safe)
L6  AEAD         XChaCha20-Poly1305 → AES-256-GCM cascade
L7  Ratchet      Double-ratchet messaging protocol
L8  Gateway      UDS/HTTPS + capability tokens (15-min TTL)
L9  Accelerator  Hailo-8 DFC for constant-time ops
L10 Tamper       GPIO monitoring + Blkdiscard kill-plan
```

---

## 🧪 Testing

### Run Known-Answer Tests (KAT)

```bash
# Rust workspace tests
make test-rust

# Go cgo tests (iceoryx2bridge converter vault)
make test-go
```

### Cross-Language KAT Vectors

```bash
# Generate WC'86 MAC test vectors (Python reference)
python3 tools/wc_ref.py
```

---

## 🔧 Configuration

Copy `.env.example` to `.env` and configure:

```bash
cp .env.example .env
# Edit .env with your settings
```

Key settings:
- `OMEGA_GATEWAY_PORT` — Gateway listen port (default: 8443)
- `OMEGA_ENTROPY_BYTES` — Default entropy draw size (default: 32)
- `OMEGA_VAULT_PATH` — Vault storage directory
- `OMEGA_TAMPER_GPIO` — Tamper detection GPIO pin

---

## 🚀 Deployment

### systemd Services

```bash
# Install services
sudo cp deploy/omega-*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable omega-entropyd omega-authd omega-vaultd
sudo systemctl start omega-entropyd omega-authd omega-vaultd
```

### nginx Reverse Proxy

```bash
# Copy nginx config
sudo cp deploy/nginx.conf /etc/nginx/sites-available/omegavault
sudo ln -s /etc/nginx/sites-available/omegavault /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

### LUKS2 Detached Header

```bash
# Provision LUKS2 container
sudo bash deploy/provision-luks2.sh /dev/sda1 /path/to/header.img
```

---

## 📖 Use Cases

### For Students & Researchers
- Learn cryptographic primitives in a controlled environment
- Experiment with post-quantum algorithms
- Verify randomness quality with CHSH/Bell tests
- No cloud dependencies — everything runs locally

### For Security Professionals
- Audit-ready implementation of NIST PQC standards
- Hardware-backed key storage for high-value targets
- Side-channel defenses (constant-time ops, memory pinning)
- Full audit trail of all cryptographic operations

### For Educators
- Demonstrate real cryptographic systems to students
- Every layer is inspectable and documented
- Interactive web console for hands-on learning
- Cross-language KAT vectors for verification

### For Privacy Advocates
- Cryptographic sovereignty — run your own infrastructure
- No third-party trust required
- One-time pad encryption for maximum security
- Shamir secret sharing for distributed trust

---

## 🤝 Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

**Note:** All cryptographic code must include known-answer tests (KAT vectors).

---

## 📄 License

MIT License — see [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- **NIST** — Post-quantum cryptography standards (FrodoKEM, HQC, SLH-DSA)
- **Hailo** — DFC accelerator SDK for constant-time operations
- **ANU** — Quantum Random Number Generator service
- **Raspberry Pi** — Hardware RNG and BCM2712 specifications

---

## 🔗 Links

- **GitHub:** https://github.com/PunitNaran/omega-fortress
- **Live Demo:** http://YOUR_PI_IP/ (requires tailnet access)
- **Documentation:** [TECH_STACK.md](TECH_STACK.md)

---

**Built with ❤️ for the cryptographic sovereignty community.**