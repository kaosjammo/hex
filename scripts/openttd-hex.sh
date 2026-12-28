#!/usr/bin/env bash
# Run after setup.sh and setup-openttd.sh. Use a private Wine prefix/display.
set -euo pipefail
source "$(dirname "$0")/env.sh"
cd "$HEX_ROOT"
ulimit -c 0
stage="$HEX_ROOT/.cache/stage2"
out=$(mktemp -d "$stage/run.XXXXXX")
echo "OpenTTD logs and saves in $out"
export QEMU_SET_ENV="LD_LIBRARY_PATH=$stage/arm64/usr/lib/aarch64-linux-gnu"
export HEX_WINEPREFIX="${HEX_WINEPREFIX:-$HEX_ROOT/.cache/wine-hex}"
export HODLL64=hex.dll
unset WAYLAND_DISPLAY
./scripts/build-dll.sh >"$out/build.log"
aarch64-w64-mingw32-clang crates/hex-rune/tests/openttd-window.c -o "$out/window.exe" -luser32
cd "$out"

run_game() {
    local name=$1 status=0
    shift
    WINEDEBUG=+loaddll timeout -k 5 600 "$HEX_ROOT/scripts/run-hex-wine.sh" "$OPENTTD_EXE" "$@" \
        >"$name.out" 2>"$name.err" || status=$?
    echo "$status" >"$name.rc"
    grep -F '[HEX] blocks=' "$name.err"
    grep -i 'Loaded .*hex\.dll" at' "$name.err"
    if grep -Ei 'Loaded .*fex[^"]*\.dll|starting fex|\[HEX\] (fault|unimplemented|panic)' "$name.err"; then
        return 1
    fi
    return "$status"
}

window() {
    WINEDEBUG=-all timeout 100 "$HEX_WINE" "$out/window.exe" "$@" 2>>window.log
}

case "${1:-all}" in
    help|world|frame|all) mode=${1:-all} ;;
    *) echo "usage: $0 [help|world|frame|all]" >&2; exit 2 ;;
esac
if [[ $mode == all || $mode == help ]]; then
    run_game help -h &
    game=$!
    sleep 3
    window >help.txt
    wait "$game"
    grep -F 'OpenTTD 16.0' help.txt
    grep -F 'OpenGFX 8.0' help.txt
    grep -F 'List of Game Scripts:' help.txt
fi

mkdir scripts
cat >world.cfg <<'CFG'
[game_creation]
map_x = 6
map_y = 6
[gui]
autosave_on_exit = true
[misc]
prefer_sprite_font = true
CFG
config="Z:${out//\//\\}\\world.cfg"
opts=(-s null -m null -b 32bpp-simple -I OpenGFX -c "$config" -x -Q -G 12345 -g)
printf '%s\n' 'script game.log' getdate getseed script >scripts/game_start.scr
if [[ $mode == all || $mode == world ]]; then
    run_game world -v null:ticks=100 -r 640x480 "${opts[@]}"
    grep -F 'Generation Seed: 12345' game.log
    mv save/autosave/exit.sav world.sav
    python3 "$HEX_ROOT/scripts/check-openttd-save.py" world.sav
fi
if [[ $mode == all || $mode == frame ]]; then
    printf '%s\n' 'zoomto 2' 'scrollto instant 27 16' 'screenshot normal size 800 600 hex-world' >>scripts/game_start.scr
    run_game frame -v win32:no_threads -r 800x600 "${opts[@]}" &
    game=$!
    png=screenshot/hex-world.png
    while kill -0 "$game" 2>/dev/null; do
        if [[ -s $png ]] && magick "$png" null: 2>/dev/null; then
            window close
            break
        fi
        sleep 1
    done
    wait "$game"
    read -r type width height colours < <(magick "$png" -format '%m %w %h %k\n' info:)
    [[ $type == PNG && $width == 800 && $height == 600 && $colours -gt 16 ]]
    cp "$png" "$HEX_ROOT/.cache/openttd-hex-screenshot.png"
    echo "$width x $height, $colours colours"
fi
