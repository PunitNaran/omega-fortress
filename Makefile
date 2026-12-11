# =============================================================================
# OMEGA-FORTRESS — one-command build
# -----------------------------------------------------------------------------
#   make wasm       crates/omega-wasm -> frontend/public/omega_wasm/ (wasm-pack --target web)
#   make web-dev    Next.js dev server (localhost:3000) with live reload
#   make web-build  Next.js static export -> frontend/out/
#   make docker     multi-stage image (Rust WASM + static web, strict CSP)
#   make test-rust  cargo test --workspace
#   make test-go    iceoryx2bridge converter vault cgo tests
#   make clean      drop build artifacts
# =============================================================================

ROOT      := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
FRONTEND  := $(ROOT)/frontend
WASM_CRATE:= $(ROOT)/crates/omega-wasm
WASM_PKG  := $(WASM_CRATE)/pkg
WASM_DEST := $(FRONTEND)/public/omega_wasm

# ----------------------------------------------------------------------------
# WASM bundle (browser enclave)
# ----------------------------------------------------------------------------
.PHONY: wasm
wasm:
	@echo "==> Building omega-wasm (wasm-pack --target web --release)..."
	cd $(WASM_CRATE) && wasm-pack build --target web --release
	@echo "==> Installing bundle into $(WASM_DEST)..."
	mkdir -p $(WASM_DEST)
	cp $(WASM_PKG)/omega_wasm.js   $(WASM_DEST)/
	cp $(WASM_PKG)/omega_wasm_bg.wasm $(WASM_DEST)/
	cp $(WASM_PKG)/omega_wasm.d.ts  $(WASM_DEST)/
	cp $(WASM_PKG)/package.json     $(WASM_DEST)/
	@echo "==> WASM bundle ready: $(WASM_DEST)"

# ----------------------------------------------------------------------------
# Frontend
# ----------------------------------------------------------------------------
.PHONY: web-dev
web-dev:
	cd $(FRONTEND) && npm install && npm run dev

.PHONY: web-build
web-build:
	cd $(FRONTEND) && npm install && npm run build
	@echo "==> Static site at $(FRONTEND)/out/"

# ----------------------------------------------------------------------------
# Docker (multi-stage)
# ----------------------------------------------------------------------------
.PHONY: docker
docker:
	@echo "==> Building OMEGA-FORTRESS image..."
	docker build -t omegafortress:latest -f $(ROOT)/Dockerfile $(ROOT)
	@echo "==> Image: omegafortress:latest"

# ----------------------------------------------------------------------------
# Tests
# ----------------------------------------------------------------------------
.PHONY: test-rust
test-rust:
	cd $(ROOT) && cargo test --workspace

.PHONY: test-go
test-go:
	cd $(ROOT)/../iceoryx2bridge/converter/vault && go test -v

# ----------------------------------------------------------------------------
# Clean
# ----------------------------------------------------------------------------
.PHONY: clean
clean:
	rm -rf $(WASM_PKG) $(FRONTEND)/out $(FRONTEND)/.next $(FRONTEND)/node_modules
	@echo "==> cleaned"
