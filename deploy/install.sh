#!/usr/bin/env bash
# PI5-OMEGA-VAULT deploy: create the user/group, copy the 7 units, enable
# them in the correct dependency order, and reload systemd.
#
# Run as root on the Pi 5. Idempotent — safe to re-run after a recompile.
set -euo pipefail

UNIT_DIR="/etc/systemd/system"
BIN_DIR="/usr/local/bin"
GROUP="omegavault"
USER="omegavault"

# 1. Dedicated user/group (Layer 2: every non-kill daemon runs as this UID).
if ! id -u "$USER" >/dev/null 2>&1; then
  groupadd --system "$GROUP"
  useradd --system --gid "$GROUP" --home-dir /var/lib/omegavault \
    --shell /usr/sbin/nologin "$USER"
  mkdir -p /var/lib/omegavault
  chown "$USER:$GROUP" /var/lib/omegavault
fi

# 2. Copy the 7 unit files.
for unit in omega-vaultd omega-entropyd omega-authd omega-hailod \
            omega-dioded omega-tamperd omega-gatewayd; do
  install -m 0644 -o root -g root "${unit}.service" "${UNIT_DIR}/${unit}.service"
done

# 3. Install the compiled binaries (assumes `make release` was run in the
# repo root and the 7 binaries are in target/release/).
if [[ -d target/release ]]; then
  for bin in omega-vaultd omega-entropyd omega-authd omega-hailod \
            omega-dioded omega-tamperd omega-pqcd omega-gatewayd; do
    if [[ -f "target/release/${bin}" ]]; then
      install -m 0755 -o root -g root "target/release/${bin}" "${BIN_DIR}/${bin}"
    fi
  done
fi

# 3b. L9 at-rest layer: LUKS2 detached-header provisioning + tamper-wipe.
# Both scripts are always installed (tamperd needs the wipe path);
# provisioning only runs when LUKS_DATA_DEV + LUKS_HEADER_DEV are both set.
install -m 0755 -o root -g root "provision-luks2.sh" "${BIN_DIR}/provision-luks2.sh"
install -m 0755 -o root -g root "wipe-luks2-header.sh" "${BIN_DIR}/wipe-luks2-header.sh"
if [[ -n "${LUKS_DATA_DEV:-}" && -n "${LUKS_HEADER_DEV:-}" ]]; then
  echo "Provisioning LUKS2 detached header (${LUKS_DATA_DEV} + ${LUKS_HEADER_DEV}) ..."
  LUKS_DATA_DEV="$LUKS_DATA_DEV" LUKS_HEADER_DEV="$LUKS_HEADER_DEV" \
    "${BIN_DIR}/provision-luks2.sh"
else
  echo "LUKS2 provisioning skipped (set LUKS_DATA_DEV + LUKS_HEADER_DEV to enable)"
fi

# 4. Reload + enable in dependency order. tamperd is first (it can kill the
# rest); entropyd next (everything else needs it); then the consumers;
# gatewayd last (it is the HTTP/WS frontend).
systemctl daemon-reload
systemctl enable --now omega-tamperd.service
systemctl enable --now omega-entropyd.service
systemctl enable --now omega-vaultd.service
systemctl enable --now omega-authd.service
systemctl enable --now omega-hailod.service
systemctl enable --now omega-dioded.service
systemctl enable --now omega-gatewayd.service

echo
echo "PI5-OMEGA-VAULT deployed. Status:"
systemctl --no-pager --legend=no list-units --type=service \
  | grep -E 'omega-' || true
echo
echo "Verify each daemon is mlock-all'd (VmLck > 0 in /proc/<pid>/status):"
echo "  for d in omega-*; do pid=\$(pgrep -f \"\$d\$\"); \\"
echo "    [[ -n \$pid ]] && grep VmLck /proc/\$pid/status; done"
