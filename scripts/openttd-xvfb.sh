#!/usr/bin/env bash
# Keep the test windows off the host desktop. The Debian host libraries are
# needed by Xvfb only. QEMU_SET_ENV supplies ARM64 libraries inside Wine.
set -euo pipefail
source "$(dirname "$0")/env.sh"
host="$HEX_ROOT/.cache/stage2/amd64/usr"
export PATH="$host/bin:$PATH"
export LD_LIBRARY_PATH="$host/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "$host/bin/xvfb-run" -a -s '-screen 0 1280x960x24 -noreset' \
    "$HEX_ROOT/scripts/openttd-hex.sh" "$@"
