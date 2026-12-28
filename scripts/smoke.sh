#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
unset DISPLAY WAYLAND_DISPLAY
ulimit -c 0
mkdir -p "$HEX_ROOT/.cache/smoke"
cd "$HEX_ROOT/.cache/smoke"
rustc --version
cargo --version
rustup target list --installed
"$QEMU_AARCH64" --version
"$QEMU_AARCH64" -L "$ARM64_SYSROOT" "$ARM64_SYSROOT/lib/ld-linux-aarch64.so.1" --version | sed -n '1p'
"$QEMU_AARCH64" -L "$ARM64_SYSROOT" "$WINE_ARM64" --version
"$QEMU_AARCH64" -L "$ARM64_SYSROOT" "$ARM64_SYSROOT/usr/bin/wineserver" -v
lld -flavor gnu --version
printf 'LIBRARY hello.dll\nEXPORTS\n  hello\n' > hello.def
llvm-dlltool -m arm64 -d hello.def -l hello.lib
test -s hello.lib

cat > hello.c <<'C'
#include <stdio.h>
int main(void) { puts("Hello from HEX"); return 0; }
C
"$CC_aarch64_unknown_linux_gnu" hello.c -o hello
file hello
"$QEMU_AARCH64" -L "$ARM64_SYSROOT" ./hello | grep -Fx 'Hello from HEX'
for arch in x86_64 aarch64 arm64ec; do
    "$arch-w64-mingw32-clang" --version | sed -n '1,2p'
    "$arch-w64-mingw32-clang" hello.c -o "$arch.exe"
done
cp x86_64.exe hello.exe
llvm-readobj --coff-load-config arm64ec.exe > arm64ec.txt
grep -F 'Format: COFF-ARM64EC' arm64ec.txt
grep -E 'CHPEMetadataPointer: 0x[1-9A-Fa-f]' arm64ec.txt
llvm-readobj --coff-load-config "$ARM64_SYSROOT/usr/lib/wine/aarch64-windows/ntdll.dll" > ntdll.txt
grep -F 'ARM64EC' ntdll.txt | sed -n '1p'

# Wine may log unavailable desktop services on a headless host. Require both
# a clean process exit and the expected application output for each test.
check_output() {
    local log=$1 expected=$2
    shift 2
    if ! timeout -k 5 150 "$@" > "$log" 2>&1 || ! grep -F "$expected" "$log"; then
        tail -n 25 "$log" >&2
        return 1
    fi
}
for exe in aarch64.exe arm64ec.exe hello.exe; do
    printf '%s via Hangover: ' "$exe"
    check_output "$exe.log" 'Hello from HEX' "$HEX_WINE" "$PWD/$exe"
done

cat > Cargo.toml <<'TOML'
[package]
name = "hex-smoke"
version = "0.0.0"
edition = "2021"
[workspace]
[[bin]]
name = "hex-smoke"
path = "main.rs"
TOML
echo 'fn main() { println!("Rust {} {}", std::env::consts::OS, std::env::consts::ARCH); }' > main.rs
for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-pc-windows-gnullvm; do
    case "$target" in
        x86_64-*) expected="Rust linux x86_64" ;;
        aarch64-unknown-*) expected="Rust linux aarch64" ;;
        aarch64-pc-*) expected="Rust windows aarch64" ;;
    esac
    check_output "$target.log" "$expected" cargo run --offline --quiet --target "$target"
done

# Nested QEMU/FEX faults on an unaligned store during OpenTTD initialisation
# with TSO enabled. Scope the workaround to this single headless invocation.
file "$OPENTTD_EXE"
check_output openttd.log 'OpenTTD command line help' env WINEDEBUG=+dialog,+loaddll \
    FEX_TSOENABLED=0 "$HEX_WINE" "$OPENTTD_EXE" -h
