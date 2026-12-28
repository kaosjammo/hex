#!/usr/bin/env bash
# Run scripts/setup.sh once, then source scripts/env.sh in Bash.
# scripts/smoke.sh builds and runs C and Rust fixtures and checks OpenTTD help.
# "$HEX_WINE" /absolute/path/to/hello.exe runs Windows programs via QEMU.
# "$WINE_ARM64" is the actual ARM64 ELF loader for inspection or direct QEMU use.
export HEX_ROOT
HEX_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
export LLVM_MINGW="$HEX_ROOT/.toolchain/llvm-mingw"
export ARM64_SYSROOT="$HEX_ROOT/.toolchain/arm64-sysroot"
export QEMU_AARCH64="$HEX_ROOT/.toolchain/bin/qemu-aarch64"
export WINE_ARM64="$ARM64_SYSROOT/usr/bin/wine"
export HEX_WINE="$HEX_ROOT/scripts/wine-arm64"
export OPENTTD_EXE="$HEX_ROOT/.cache/openttd/openttd.exe"
export PATH="$HEX_ROOT/.toolchain/bin:$LLVM_MINGW/bin:${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$HEX_ROOT/scripts/arm64-linux-cc"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="$QEMU_AARCH64 -L $ARM64_SYSROOT"
export CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER="$LLVM_MINGW/bin/aarch64-w64-mingw32-clang"
export CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_RUNNER="$HEX_WINE"
export CC_aarch64_unknown_linux_gnu="$CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"
export CC_aarch64_pc_windows_gnullvm="$CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER"
export AR_aarch64_unknown_linux_gnu="$LLVM_MINGW/bin/llvm-ar"
export AR_aarch64_pc_windows_gnullvm="$LLVM_MINGW/bin/llvm-ar"
if [[ -f "$HEX_ROOT/.toolchain/rust-channel" ]]; then
    export RUSTUP_TOOLCHAIN
    RUSTUP_TOOLCHAIN=$(<"$HEX_ROOT/.toolchain/rust-channel")
fi
