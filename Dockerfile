# =============================================================================
# OMEGA-FORTRESS — multi-stage image
#   stage 1 (rust)    : wasm-pack build of crates/omega-wasm -> pkg/
#   stage 2 (node)    : Next.js static export (output: 'export') -> out/
#   stage 3 (nginx)   : serve the static site + WASM bundle with strict CSP
#
# Build:  docker build -t omegafortress:latest .
# Run:    docker run -d -p 8443:8443 omegafortress:latest
# =============================================================================

# ---------- stage 1: Rust -> WASM --------------------------------------------
FROM rust:1.96-slim AS rust
# wasm32 target + wasm-pack
RUN rustup target add wasm32-unknown-unknown \
 &&  cargo install wasm-pack --version 0.14.0
WORKDIR /build
# Only the workspace manifest + the wasm crate (and its path deps) are needed.
COPY Cargo.toml Cargo.lock* ./
COPY crates/ crates/
# Compile the browser enclave bundle.
RUN cd crates/omega-wasm && wasm-pack build --target web --release

# ---------- stage 2: Node -> Next.js static export --------------------------
FROM node:22-slim AS web
WORKDIR /build
COPY frontend/package*.json ./
RUN npm install
COPY frontend/ ./
# Bring in the WASM bundle from the rust stage.
COPY --from=rust /build/crates/omega-wasm/pkg/omega_wasm.js      /build/public/omega_wasm/
COPY --from=rust /build/crates/omega-wasm/pkg/omega_wasm_bg.wasm /build/public/omega_wasm/
COPY --from=rust /build/crates/omega-wasm/pkg/omega_wasm.d.ts   /build/public/omega_wasm/
COPY --from=rust /build/crates/omega-wasm/pkg/package.json       /build/public/omega_wasm/
# The static WebWorker that loads the wasm bundle (lives in frontend/public).
COPY frontend/public/omega_wasm/crypto.worker.js /build/public/omega_wasm/
RUN npm run build

# ---------- stage 3: nginx with strict CSP -----------------------------------
FROM nginx:1.27-alpine AS runtime
# Static site
COPY --from=web /build/out/ /usr/share/nginx/html/
# Strict CSP (matches frontend/src/app/layout.tsx) + no cache on the WASM bundle
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s \
  CMD wget -q --spider http://127.0.0.1:8443/ || exit 1
CMD ["nginx", "-g", "daemon off;"]
