#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
cd "$HEX_ROOT"
target=arm64ec-pc-windows-msvc
out="$HEX_ROOT/target/hex-dll"
asm=crates/hex-rune/asm
mkdir -p "$out"
stage=$(mktemp -d "$out/.link.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
# Requires rustup toolchain install nightly --profile minimal --component rust-src
cargo +nightly build --target-dir target --locked --release -Z build-std=core,alloc --target "$target" -p hex-rune "$@"
lib="target/$target/release/hex_rune.lib"
cc=arm64ec-w64-mingw32-clang
for unit in metadata trampolines; do
    "$cc" -c "$asm/$unit.S" -o "$out/$unit.obj"
done
# The Wine work-list export is missing from MinGW's import library.
printf 'LIBRARY ntdll.dll\nEXPORTS\n    ProcessPendingCrossProcessEmulatorWork\n' > "$out/work.def"
llvm-dlltool -m arm64ec -d "$out/work.def" -l "$out/work.lib"
# ntdllcrt supplies ntdll's own memory primitives. Only the native indirect
# call helper is pulled from mingwex. hex_start is a leaf returning TRUE.
"$cc" -shared -nostdlib -Wl,-e,hex_start,--gc-sections,--no-insert-timestamp \
    -o "$stage/hex.dll" "$out/trampolines.obj" "$out/metadata.obj" "$asm/hex.def" \
    "$lib" "$out/work.lib" -lntdll -lntdllcrt -lmingwex -lclang_rt.builtins-aarch64
python3 crates/hex-rune/verify-pe.py "$stage/hex.dll" "$lib" "$out/trampolines.obj" \
    "$out/metadata.obj" | tee "$stage/verification.log"
# Publish only an image that passed every verification step.
mv "$stage/hex.readobj.txt" "$stage/verification.log" "$out/"
mv "$stage/hex.dll" "$out/hex.dll"
