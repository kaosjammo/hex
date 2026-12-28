#!/usr/bin/env bash
# User-space install for x86-64 GNU/Linux. Requires Bash, curl, bsdtar and coreutils.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Requires x86-64 Linux' >&2; exit 1; }
cache=$PWD/.cache/downloads
tools=$PWD/.toolchain
sysroot=$tools/arm64-sysroot
mkdir -p "$cache" "$sysroot" "$tools"/{bin,llvm-mingw} .cache/openttd

fetch() {
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "$1" -o "$2"
}

while read -r hash name url; do
    dest="$cache/$name"
    if ! echo "$hash  $dest" | sha256sum --check --status 2>/dev/null; then
        if ! fetch "$url" "$dest.part"; then
            # Debian removes superseded packages from its live mirrors.
            [[ $url == https://deb.debian.org/debian/* ]] || exit 1
            fetch "https://snapshot.debian.org/archive/debian/20261227T000000Z/${url#https://deb.debian.org/debian/}" "$dest.part"
        fi
        echo "$hash  $dest.part" | sha256sum -c -
        mv "$dest.part" "$dest"
    fi
done < scripts/toolchain.lock

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
if ! command -v rustup >/dev/null; then
    chmod +x "$cache/rustup-init"
    "$cache/rustup-init" -y --no-modify-path --profile minimal --default-toolchain stable
fi
# Reuse stable when it matches the tested release. Leave existing defaults alone.
channel=1.101.0
if [[ $(rustup run stable rustc --version 2>/dev/null || :) == "rustc $channel "* ]]; then
    channel=stable
else
    rustup toolchain install "$channel" --profile minimal --no-self-update
fi
rustup target add --toolchain "$channel" x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-pc-windows-gnullvm
echo "$channel" > "$tools/rust-channel"

bsdtar xf "$cache/llvm.tar.xz" -C "$tools/llvm-mingw" --strip-components=1
bsdtar xf "$cache/openttd.zip" -C .cache/openttd --strip-components=1
bsdtar xOf "$cache/qemu-user.deb" data.tar.xz |
    bsdtar xf - -C "$tools" --strip-components=2 ./usr/bin/qemu-aarch64
for package in libc6 libc6-dev libgcc-s1 libgcc-14-dev libstdcpp linux-libc-dev; do
    bsdtar xOf "$cache/$package.deb" 'data.tar.*' | bsdtar xf - -C "$sysroot"
done
ln -sfn usr/lib "$sysroot/lib"
for package in hangover-wine hangover-libarm64ecfex hangover-libwow64fex; do
    bsdtar xOf "$cache/hangover.tar" "${package}_*.deb" |
        bsdtar xOf - 'data.tar.*' | bsdtar xf - -C "$sysroot"
done

# Wine execs its preloader for each PE child. Pass the supplied loader and
# arguments to QEMU instead, keeping the original ARM64 preloader alongside.
preloader=$sysroot/usr/lib/wine/aarch64-unix/wine-preloader
mv -f "$preloader" "$preloader.arm64"
cat > "$preloader" <<'SH'
#!/bin/sh
root=$(cd "$(dirname "$0")/../../../.." && pwd)
exec "$root/../bin/qemu-aarch64" -L "$root" -E WINELOADERNOEXEC=1 "$@"
SH
chmod +x "$preloader"
echo 'Toolchain installed. Run source scripts/env.sh and scripts/smoke.sh.'
