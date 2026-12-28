#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
if (($# == 0)); then echo "usage: $0 executable [args...]" >&2; exit 2; fi
exe=$(realpath -e -- "$1")
shift
export HEX_WINEPREFIX="${HEX_WINEPREFIX:-$HEX_ROOT/.cache/wine-hex}"
dll="$HEX_ROOT/target/hex-dll/hex.dll"
[[ -s $dll ]] || "$HEX_ROOT/scripts/build-dll.sh" >&2
# Use native ARM64 reg.exe even on a new prefix. No guest CPU is required.
reg="$ARM64_SYSROOT/usr/lib/wine/aarch64-windows/reg.exe"
key='HKLM\Software\Microsoft\Wow64\amd64'
"$HEX_WINE" "$reg" add "$key" /ve /t REG_SZ /d hex.dll /f /reg:64 >&2
system="$HEX_WINEPREFIX/drive_c/windows/system32"
temp=$(mktemp "$system/hex.dll.XXXXXX")
trap 'rm -f "$temp"' EXIT
install -m 755 "$dll" "$temp"
mv -fT "$temp" "$system/hex.dll"
# Hangover 12.0-rc3 selects its emulator through HODLL64. Keep the
# registry default above for builds following upstream Wine.
export HODLL64=hex.dll
exec "$HEX_WINE" "$exe" "$@"
