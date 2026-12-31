#!/usr/bin/env bash
# Native instruction cost only. No Wine, guest dispatch or hot code cache.
set -euo pipefail
source "$(dirname "$0")/env.sh"
out=${1:?new directory for measurements}
mkdir "$out"
cd "$out"
test "$(uname -m)" = x86_64
test "$(adb -d shell uname -m)" = aarch64
src=$HEX_ROOT/crates/hex-omen/scalar-cost.c
gcc -O2 -Wall -Wextra -Werror "$src" -o native
"$CC_aarch64_unknown_linux_gnu" -static -O2 -Wall -Wextra -Werror "$src" -o arm
./native >reference.csv
sha256sum native arm reference.csv >binaries.txt
remote=$(adb -d shell mktemp -d /data/local/tmp/hex-scalar.XXXXXXXX)
[[ $remote =~ ^/data/local/tmp/hex-scalar\.[a-zA-Z0-9]+$ ]]
cleanup_scalar() {
    adb -d shell "rm -f '$remote/arm' && rmdir '$remote'"
}
trap cleanup_scalar EXIT
adb -d push arm "$remote/" >/dev/null
adb -d shell "chmod 700 '$remote/arm'"
test "$(adb -d shell "sha256sum '$remote/arm'" | cut -d' ' -f1)" = "$(sha256sum arm | cut -d' ' -f1)"
echo 'cpu,target_percent,small_inputs,trial,path,ns,checksum' >samples.csv
for cpu in 0 4 6; do
    mask=$(printf '%x' "$((1 << cpu))")
    adb -d shell "taskset $mask '$remote/arm' $cpu" | tr -d '\r' >>samples.csv
done
python3 "$HEX_ROOT/scripts/summarise-scalar-conversion.py" . | tee summary.csv
