import Link from "next/link";
import Icon from "@/components/icon";

export default function LandingPage() {
  return (
    <div className="landing">
      {/* Hero Section */}
      <section className="hero">
        <div className="hero-content">
          <div className="hero-badge">
            <Icon name="shield" size={16} />
            <span>Post-Quantum Security Stack</span>
          </div>
          
          <h1 className="hero-title">
            OMEGA-FORTRESS
            <span className="hero-subtitle">Pi 5 Cryptographic Enclave</span>
          </h1>
          
          <p className="hero-description">
            A 10-layer security stack combining hardware entropy, post-quantum cryptography, 
            and browser-based WASM enclaves. Built for researchers, security professionals, 
            and anyone who needs cryptographic sovereignty.
          </p>
          
          <div className="hero-actions">
            <Link href="/" className="btn btn-primary btn-lg">
              <Icon name="bolt" size={18} />
              Launch Console
            </Link>
            <a href="https://github.com/PunitNaran/omega-fortress" className="btn btn-secondary btn-lg" target="_blank" rel="noopener">
              <Icon name="link" size={18} />
              View on GitHub
            </a>
          </div>
          
          <div className="hero-stats">
            <div className="stat">
              <span className="stat-value">10</span>
              <span className="stat-label">Security Layers</span>
            </div>
            <div className="stat">
              <span className="stat-value">12</span>
              <span className="stat-label">Rust Crates</span>
            </div>
            <div className="stat">
              <span className="stat-value">PQC</span>
              <span className="stat-label">Quantum-Safe</span>
            </div>
            <div className="stat">
              <span className="stat-value">WASM</span>
              <span className="stat-label">Browser Enclave</span>
            </div>
          </div>
        </div>
        
        <div className="hero-visual">
          <div className="terminal-mock">
            <div className="terminal-header">
              <span className="terminal-dot red"></span>
              <span className="terminal-dot yellow"></span>
              <span className="terminal-dot green"></span>
              <span className="terminal-title">omega-cli</span>
            </div>
            <div className="terminal-body">
              <div className="terminal-line">
                <span className="terminal-prompt">$</span>
                <span className="terminal-cmd">omega-cli entropy draw 256</span>
              </div>
              <div className="terminal-line terminal-output">
                ✓ Drew 256 bytes from 5-source entropy pool
              </div>
              <div className="terminal-line terminal-output">
                ✓ Shannon entropy: 7.998 bits/byte
              </div>
              <div className="terminal-line terminal-output">
                ✓ CHSH parameter: S = 2.842 (violates Bell inequality)
              </div>
              <div className="terminal-line">
                <span className="terminal-prompt">$</span>
                <span className="terminal-cmd">omega-cli vault seal secret.txt</span>
              </div>
              <div className="terminal-line terminal-output">
                ✓ Shamir 3-of-5 split complete
              </div>
              <div className="terminal-line terminal-output">
                ✓ LUKS2 detached header created
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Features Grid */}
      <section className="features">
        <h2 className="section-title">Security Architecture</h2>
        <p className="section-description">
          Every layer is independently auditable and composable. Use what you need, ignore what you don&apos;t.
        </p>
        
        <div className="features-grid">
          <div className="feature-card">
            <div className="feature-icon">
              <Icon name="chip" size={24} />
            </div>
            <h3>Hardware Entropy</h3>
            <p>BCM2712 hardware RNG, ARM64 jitter, IIO shot-noise, and ANU QRNG feed into a SHA3-512 sponge. CHSH/BB84 quantum gate validates randomness quality.</p>
          </div>
          
          <div className="feature-card">
            <div className="feature-icon">
              <Icon name="lock" size={24} />
            </div>
            <h3>Post-Quantum Crypto</h3>
            <p>X25519 + FrodoKEM-1344 + HQC-256 triple-hybrid KEM. SLH-DSA-SHAKE-256s signatures. XChaCha20-Poly1305 → AES-256-GCM cascade AEAD.</p>
          </div>
          
          <div className="feature-card">
            <div className="feature-icon">
              <Icon name="signal" size={24} />
            </div>
            <h3>Browser Enclave</h3>
            <p>WebAssembly crypto runs entirely in the browser. Key material never leaves the page. Zeroized on route leave. Works offline.</p>
          </div>
          
          <div className="feature-card">
            <div className="feature-icon">
              <Icon name="box" size={24} />
            </div>
            <h3>Cold Vault</h3>
            <p>One-time pad encryption, multipass fsync shred, Shamir 3-of-5 secret sharing, and LUKS2 detached-header containers.</p>
          </div>
          
          <div className="feature-card">
            <div className="feature-icon">
              <Icon name="shield" size={24} />
            </div>
            <h3>Side-Channel Defense</h3>
            <p>mlockall memory pinning, Hailo-8 DFC accelerator for constant-time ops, GPIO 14 one-way diode exfil path, Blkdiscard kill-plan.</p>
          </div>
          
          <div className="feature-card">
            <div className="feature-icon">
              <Icon name="pen" size={24} />
            </div>
            <h3>Open Source</h3>
            <p>12 Rust crates, MIT licensed. Cross-language KAT vectors (Rust, Python, Go). Reproducible builds. Full audit trail.</p>
          </div>
        </div>
      </section>

      {/* Use Cases */}
      <section className="use-cases">
        <h2 className="section-title">Built For</h2>
        
        <div className="use-case-grid">
          <div className="use-case">
            <h3>🎓 Students & Researchers</h3>
            <p>Learn cryptographic primitives in a controlled environment. Experiment with quantum-safe algorithms without cloud dependencies.</p>
          </div>
          
          <div className="use-case">
            <h3>🔒 Security Professionals</h3>
            <p>Audit-ready implementation of NIST post-quantum standards. Hardware-backed key storage for high-value targets.</p>
          </div>
          
          <div className="use-case">
            <h3>🏫 Educators</h3>
            <p>Demonstrate real cryptographic systems to students. Every layer is inspectable, every operation is logged.</p>
          </div>
          
          <div className="use-case">
            <h3>🚀 Privacy Advocates</h3>
            <p>Cryptographic sovereignty. Run your own security infrastructure without trusting third parties.</p>
          </div>
        </div>
      </section>

      {/* Quick Start */}
      <section className="quick-start">
        <h2 className="section-title">Get Started in 3 Steps</h2>
        
        <div className="steps">
          <div className="step">
            <div className="step-number">1</div>
            <h3>Clone & Build</h3>
            <pre className="code-block">
              <code>{`git clone https://github.com/PunitNaran/omega-fortress
cd omega-fortress
make wasm && make web-build`}</code>
            </pre>
          </div>
          
          <div className="step">
            <div className="step-number">2</div>
            <h3>Deploy to Pi 5</h3>
            <pre className="code-block">
              <code>{`# Copy to Pi 5
scp -r out/ dietpi@YOUR_PI_IP:/var/www/omegavault/

# Start daemons
sudo systemctl start omega-{entropy,auth,vault}d`}</code>
            </pre>
          </div>
          
          <div className="step">
            <div className="step-number">3</div>
            <h3>Access Console</h3>
            <pre className="code-block">
              <code>{`# Open in browser
http://YOUR_PI_IP/

# Or CLI
omega-cli entropy draw 256
omega-cli vault seal secret.txt`}</code>
            </pre>
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="cta">
        <h2>Ready to Take Control?</h2>
        <p>Join the growing community building cryptographic sovereignty.</p>
        <div className="cta-actions">
          <Link href="/" className="btn btn-primary btn-lg">
            Launch Console
          </Link>
          <a href="https://github.com/PunitNaran/omega-fortress" className="btn btn-secondary btn-lg" target="_blank" rel="noopener">
            Star on GitHub
          </a>
        </div>
      </section>
    </div>
  );
}
