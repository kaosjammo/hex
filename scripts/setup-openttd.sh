#!/usr/bin/env bash
# Extra userspace dependencies for exercising the Win64 GDI driver under QEMU.
set -euo pipefail
source "$(dirname "$0")/env.sh"
cd "$HEX_ROOT"
cache=.cache/stage2
mkdir -p "$cache"/{amd64,arm64} .cache/openttd/baseset .cache/downloads
fetch_checked() {
    local hash=$1 url=$2 dest=$3
    if ! echo "$hash  $dest" | sha256sum --check --status 2>/dev/null; then
        curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "$url" -o "$dest.part"
        echo "$hash  $dest.part" | sha256sum -c -
        mv "$dest.part" "$dest"
    fi
}
gfx=opengfx-8.0-all.zip
fetch_checked 43a0c1dabf39cb865394f3a6cc36d4da5c10ecfaaf55652043104806810903be \
    "https://cdn.openttd.org/opengfx-releases/8.0/$gfx" ".cache/downloads/$gfx"
bsdtar xf ".cache/downloads/$gfx" -C .cache/openttd/baseset opengfx-8.0.tar
while read -r hash url; do
    name=${url##*/}
    arch=${name##*_}
    arch=${arch%.deb}
    package="$cache/${name%%_*}.$arch.deb"
    fetch_checked "$hash" "$url" "$package"
    bsdtar xOf "$package" 'data.tar.*' | bsdtar xf - -C "$cache/$arch"
done < scripts/openttd-x11.lock
