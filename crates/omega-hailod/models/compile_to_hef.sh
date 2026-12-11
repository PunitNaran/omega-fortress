#!/usr/bin/env bash
# Phase 4 — compile an ONNX model to a Hailo-8 .hef via the Dataflow Compiler.
#
# DFC 3.34.0 is a .whl (x86-only), NOT a .deb — it lives in a venv.
# One-time prereq (registration-gated, not on PyPI):
#   Hailo Developer Zone  ->  hailo_dataflow_compiler-3.34.0-py3-none-linux_x86_64.whl
#   python3.11 -m venv .venv-dfc && .venv-dfc/bin/pip install <that>.whl
#
# DFC 3.34.0 is a THREE-step pipeline (no more one-shot hailo_dfcc):
#   1. parser   onnx -> .har   (import + normalize the graph)
#   2. optimize  .har -> .har   (calibrate + int8-quantize the weights)
#   3. compiler  .har -> .hef   (map onto the Hailo-8 accelerator)
#
# Usage:
#   ./compile_to_hef.sh [input.onnx] [hailo8|hailo8l] [path-to/.venv-dfc/bin/hailo]
#
# Output: <input>.hef  (deploy to the Pi 5, load with libhailort / hailo_platform).
set -euo pipefail

IN="${1:-pmic.onnx}"
ARCH="${2:-hailo8}"
HAILO="${3:-/home/punit/pi5-omegavault/.venv-dfc/bin/hailo}"
NET="${IN%.onnx}"
RAW="${NET}.har"
Q="${NET}_q.har"
OUT="${NET}.hef"

if ! command -v "$HAILO" >/dev/null 2>&1; then
  echo "DFC 'hailo' CLI not found at: $HAILO" >&2
  echo "  install the DFC .whl into a py3.11 venv, then pass its bin/hailo as \$3" >&2
  exit 1
fi

echo "DFC:    $($HAILO --version 2>/dev/null | head -1)"
echo "Input:  $IN"
echo "Target:  $ARCH"

# 1. parser: onnx -> .har
"$HAILO" parser onnx "$IN" --net-name "$NET" --hw-arch "$ARCH" -y

# 2. optimize: calibrate + int8 quantize (random calib set is enough for a synthetic net)
"$HAILO" optimize "$RAW" --hw-arch "$ARCH" --use-random-calib-set --output-har-path "$Q"

# 3. compiler: .har -> .hef
"$HAILO" compiler "$Q" --hw-arch "$ARCH" --output-dir "$(dirname "$IN")"

echo
echo "OK  wrote $OUT  ($(wc -c < "$OUT") bytes)"
echo "Next: scp $OUT  root@<pi5>:/opt/omega/hailod/"
# ponytail: --use-random-calib-set for a synthetic 32x32 net; a real PMIC side-channel
# model should feed it a representative dataset via --representative-data-set for best accuracy.
