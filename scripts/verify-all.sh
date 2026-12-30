#!/usr/bin/env bash
# Single-command host verification gate for HEX (see COORDINATION.md).
# Runs all six mandatory host checks before physical ARM64 TRIWIZARD validation.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
source scripts/env.sh

echo "=== [1/6] cargo test --workspace --locked ==="
cargo test --workspace --locked

echo "=== [2/6] verify-omen.sh (differential x86-64 vs AArch64 oracle) ==="
./scripts/verify-omen.sh

echo "=== [3/6] build-dll.sh (ARM64EC PE/CHPE/export/forbidden-register check) ==="
./scripts/build-dll.sh

echo "=== [4/6] Win64 integration bridge (HEX_ENGINE=v2) ==="
HEX_ENGINE=v2 crates/hex-rune/tests/bridge.sh

echo "=== [5/6] Win64 integration bridge (HEX_ENGINE=stage3a) ==="
HEX_ENGINE=stage3a crates/hex-rune/tests/bridge.sh

echo "=== [6/6] WARD/CURSE memory reclamation stress test ==="
crates/hex-rune/tests/mem_stress.sh

echo "ALL 6 HEX HOST GATES PASSED."
