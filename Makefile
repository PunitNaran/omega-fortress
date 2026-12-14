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
# Pi 5 deploy (run from repo root; requires SSH key access to the Pi)
#   make deploy  rsync repo + build release on the Pi, install units + site
# ----------------------------------------------------------------------------
.PHONY: deploy
PI5 ?= punit@192.168.1.214
PI5_DIR ?= /home/dietpi/omegavault

deploy:
	@echo "==> Shipping source to $(PI5)..."
	rsync -az --delete --exclude target --exclude node_modules --exclude frontend/out \
	  --exclude .git $(ROOT)/ $(PI5):$(PI5_DIR)/
	@echo "==> Building release + static site on the Pi..."
	ssh $(PI5) 'cd $(PI5_DIR) && cargo build --release && cd frontend && npm ci && npm run build'
	@echo "==> Installing daemons + site on the Pi..."
	ssh $(PI5) 'cd $(PI5_DIR)/deploy && sudo bash install.sh && \
	  sudo rm -rf /var/www/omegavault && sudo mkdir -p /var/www/omegavault && \
	  sudo cp -r $(PI5_DIR)/frontend/out/. /var/www/omegavault/ && \
	  sudo systemctl restart omega-gatewayd'
	@echo "==> Deployed. Verify: ssh $(PI5) 'systemctl status omega-gatewayd'"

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
