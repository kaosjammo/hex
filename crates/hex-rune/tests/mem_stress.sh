#!/usr/bin/env bash
# Exercise the actual Win64 SMC workload through a verified release DLL.
set -euo pipefail
cd "$(dirname "$0")/../../.."
source scripts/env.sh
ulimit -c 0
out=target/hex-dll
scripts/build-dll.sh
x86_64-w64-mingw32-clang -O2 -nostdlib -Wl,-e,start \
    crates/hex-rune/tests/mem_stress.c -lkernel32 -o "$out/mem_stress.exe"
HEX_CODE_CACHE_MB=2 HEX_PROFILE=0 WINEDEBUG=-all timeout -k 5 600 \
    scripts/run-hex-wine.sh "$out/mem_stress.exe" >"$out/mem_stress.out" 2>"$out/mem_stress.log"
grep -E ' cache_mb=2 ' "$out/mem_stress.log"
grep -E ' ward_reclaimed_slabs=[1-9][0-9]* curse_reclaimed_blocks=[1-9][0-9]*$' "$out/mem_stress.log"
