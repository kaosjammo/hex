#!/usr/bin/env bash
# Run with two verified DLLs, an x86-64 host and one physical USB handset
# already provisioned by TRIWIZARD. Use an isolated prefix and DLL names.
set -euo pipefail
source "$(dirname "$0")/env.sh"
baseline=$(realpath "${1:?reduced DLL}")
candidate=$(realpath "${2:?candidate DLL}")
out=${3:?new output directory}
suite=${TRIWIZARD_ROOT:-"$HEX_ROOT/../triwizard"}/.cache/cross-workloads/cross_workload_suite.exe
test -f "$suite" && test -f "$baseline" && test -f "$candidate" || exit 1
test "$(uname -m)" = x86_64
test "$(adb -d shell uname -m)" = aarch64
mkdir "$out"
cd "$out"
src=$HEX_ROOT/crates/hex-rune/tests/x87-bench.c
probe_args=(--focused-only)
if [[ ${VARIANTS_ONLY:-0} == 1 ]]; then
    src=$HEX_ROOT/crates/hex-rune/tests/x87-variants.c
    probe_args=(--variants)
elif [[ ${ALIASES_ONLY:-0} == 1 ]]; then
    src=$HEX_ROOT/crates/hex-rune/tests/x87-aliases.c
    probe_args=(--aliases)
elif [[ ${STATUS_ONLY:-0} == 1 ]]; then
    src=$HEX_ROOT/crates/hex-rune/tests/x87-status.c
    probe_args=(--status)
elif [[ ${SCALAR_ADD_ONLY:-0} == 1 ]]; then
    src=$HEX_ROOT/crates/hex-rune/tests/x87-scalar-add.c
    probe_args=(--scalar-add)
elif [[ ${CONVERSIONS_ONLY:-0} == 1 ]]; then
    cmp "$baseline" "$candidate"
    src=$HEX_ROOT/crates/hex-rune/tests/x87-conversion-cost.c
    probe_args=(--conversions)
elif [[ ${CALLBACKS_ONLY:-0} == 1 ]]; then
    src=$HEX_ROOT/crates/hex-rune/tests/x87-callbacks.c
    probe_args=(--callbacks)
elif [[ ${ARRAYS_ONLY:-0} == 1 ]]; then
    src=$HEX_ROOT/crates/hex-rune/tests/x87-arrays.c
    probe_args=(--arrays)
fi
gcc -O2 "$src" -o reference
./reference > native.txt
if [[ ${CONVERSIONS_ONLY:-0} == 1 ]]; then
    ./reference helper >helper-native.txt
    cmp <(tail -n+2 native.txt | sed 's/ms=[^ ]* //') <(tail -n+2 helper-native.txt | sed 's/ms=[^ ]* //')
fi
# Use the system formatter for the callback comparison. The older build
# cannot run the inline strlen used by MinGW's formatter (see bridge.sh).
winflags=()
if [[ ${CALLBACKS_ONLY:-0} == 1 ]]; then winflags+=(-D__USE_MINGW_ANSI_STDIO=0); fi
x86_64-w64-mingw32-clang -O2 "${winflags[@]}" "$src" -o precision.exe
gcc -O2 "$HEX_ROOT/crates/hex-rune/tests/x87-pending.c" -o pending-native
./pending-native > pending-native.txt
x86_64-w64-mingw32-clang -O2 -D__USE_MINGW_ANSI_STDIO=0 "$HEX_ROOT/crates/hex-rune/tests/x87-pending.c" -o pending.exe
x86_64-w64-mingw32-clang -nostdlib -Wl,-e,start "$HEX_ROOT/crates/hex-rune/tests/x87-fault.S" -lkernel32 -o fault.exe
trans=$HEX_ROOT/crates/hex-rune/tests/x87-trans.c
gcc -O2 "$trans" -o trans-native
./trans-native > trans-reference.log
grep '^TRANS ' trans-reference.log > trans-native.txt
grep '^LOG ' trans-reference.log > log-native.txt
x86_64-w64-mingw32-clang -O2 -D__USE_MINGW_ANSI_STDIO=0 "$trans" -o trans.exe
cp "$suite" cross.exe
cp "$baseline" reduced.dll
cp "$candidate" candidate.dll
sha256sum reduced.dll candidate.dll precision.exe cross.exe reference pending.exe pending-native fault.exe trans-native trans.exe > hashes.txt
root=/data/local/tmp/triwizard
lane=adaptive87-$(date +%s)-$$
remote=$root/work/$lane
# Keep the Wine HODLL64 name short. Long names can select the default engine.
stem=$(printf "h%04x" "$(($$ % 65536))")
adb -d shell "mkdir '$remote' && mkdir '$root/runs/$lane'"
cleanup() {
    adb -d shell "rm -rf '$remote' '$root/runs/$lane'" || true
}
trap cleanup EXIT
adb -d push precision.exe cross.exe pending.exe fault.exe trans.exe "$remote/" >/dev/null
# Use the installed TRIWIZARD loader settings. Change only the working
# directory and prefix so concurrent benchmark suites cannot be overwritten.
adb -d shell "cat $root/bin/cross-run.sh" | sed \
    -e "s@runs/cross-hex-v2\$@runs/$lane@" \
    -e "s@work/cross/@work/$lane/@" \
    -e "s@/engines/@/work/$lane/@" > run.sh
grep -q "runs/$lane" run.sh
grep -q "work/$lane/" run.sh
adb -d push run.sh "$remote/" >/dev/null
adb -d shell 'getprop ro.product.model; getprop ro.build.version.release; uname -m' > device.txt
for engine in reduced candidate; do
    dest="$remote/$stem-${engine:0:1}.dll"
    adb -d push "$engine.dll" "$dest" >/dev/null
    test "$(adb -d shell sha256sum "$dest" | cut -d' ' -f1)" = "$(sha256sum "$engine.dll" | cut -d' ' -f1)"
done
# Keep full output streams to detect missing blocks and early exits.
name=
ext=txt
if [[ ${CHECK_SPLIT_ONLY:-0} == 1 ]]; then
    name=split
    ext=csv
elif [[ ${CHECK_WORDS_ONLY:-0} == 1 ]]; then
    name=words
elif [[ ${CHECK_STREAM_ONLY:-0} == 1 ]]; then
    name=stream
elif [[ ${CHECK_WRITABLE_ONLY:-0} == 1 ]]; then
    name=writable
elif [[ ${CHECK_MASKS_ONLY:-0} == 1 ]]; then
    name=mask
elif [[ ${CHECK_LEGACY_ONLY:-0} == 1 ]]; then
    name=legacy
elif [[ ${CHECK_EDIT_ONLY:-0} == 1 ]]; then
    name=edit
elif [[ ${CHECK_CONTROL_ONLY:-0} == 1 ]]; then
    name=control
elif [[ ${CHECK_MOVSB_ONLY:-0} == 1 ]]; then
    name=movsb
elif [[ ${CHECK_REDUCE_ONLY:-0} == 1 ]]; then
    name=reduce
elif [[ ${CHECK_COMPARE_ONLY:-0} == 1 ]]; then
    name=compare
elif [[ ${CHECK_CHAINS_ONLY:-0} == 1 ]]; then
    name=chains
elif [[ ${CHECK_SUMS_ONLY:-0} == 1 ]]; then
    name=sums
elif [[ ${CHECK_SCALED_ONLY:-0} == 1 ]]; then
    name=scaled
elif [[ ${CHECK_FPLOOP_ONLY:-0} == 1 ]]; then
    name=fploop
elif [[ ${CHECK_ENVIRONMENT_ONLY:-0} == 1 ]]; then
    name=environment
elif [[ ${CHECK_SAHF_ONLY:-0} == 1 ]]; then
    name=sahf
elif [[ ${CHECK_SUMFAULT_ONLY:-0} == 1 ]]; then
    name=sumfault
elif [[ ${CHECK_DECIMAL_ONLY:-0} == 1 ]]; then
    name=decimal
elif [[ ${CHECK_POINTERS_ONLY:-0} == 1 ]]; then
    name=pointers
elif [[ ${CHECK_PRIORITY_ONLY:-0} == 1 ]]; then
    name=priority
elif [[ ${CHECK_UNALIGNED_ONLY:-0} == 1 ]]; then
    name=unaligned
elif [[ ${CHECK_GUARDS_ONLY:-0} == 1 ]]; then
    name=guards
elif [[ ${CHECK_RANGE_ONLY:-0} == 1 ]]; then
    name=range
elif [[ ${CHECK_STACK_ONLY:-0} == 1 ]]; then
    name=stack
elif [[ ${CHECK_EXCEPTIONS_ONLY:-0} == 1 ]]; then
    name=exceptions
elif [[ ${CHECK_RECOVERY_ONLY:-0} == 1 ]]; then
    name=recovery
elif [[ ${CHECK_TAGS_ONLY:-0} == 1 ]]; then
    name=tags
elif [[ ${CHECK_MMX_ONLY:-0} == 1 ]]; then
    name=mmx
elif [[ ${CHECK_CONVERT_ONLY:-0} == 1 ]]; then
    name=convert
elif [[ ${CHECK_TINY_ONLY:-0} == 1 ]]; then
    name=tiny
elif [[ ${CHECK_PAIRS_ONLY:-0} == 1 ]]; then
    name=pair
fi
if [[ -n $name ]]; then
    # Exercise the v2 single-block decoder without changing timing runs.
    trace_fusion=1
    if [[ ${SINGLE_BLOCK:-0} == 1 ]]; then trace_fusion=0; fi
    fixture=$name
    if [[ $name == mask || $name == pair ]]; then fixture=${name}s; fi
    src=$HEX_ROOT/crates/hex-rune/tests/x87-$fixture.c
    gcc -O2 "$src" -o "$name-native"
    "./$name-native" >"$name-native.$ext"
    flags=()
    if [[ $name == edit ]]; then
        if [[ ${REMOTE_APC:-0} == 1 ]]; then flags+=(-DREMOTE_APC); fi
        case ${CONTINUE_FORM:-ordinary} in
            ordinary) ;;
            extended) flags+=(-DEXTENDED_CONTINUE) ;;
            structured) flags+=(-DEXTENDED_CONTINUE -DSTRUCTURED_CONTINUE) ;;
            *) echo "Unknown continuation form" >&2; exit 2 ;;
        esac
    fi
    x86_64-w64-mingw32-clang -O2 -D__USE_MINGW_ANSI_STDIO=0 "${flags[@]}" "$src" -o "$name.exe"
    adb -d push "$name.exe" "$remote/" >/dev/null
    timeout 240 adb -d shell "HEX_V2_TRACE=$trace_fusion sh $remote/run.sh hex-v2 'C:\\cross\\$name.exe' 1 $stem-c.dll >$remote/results.txt" >"$name.log" 2>&1
    adb -d pull "$remote/results.txt" "$name-results.txt" >/dev/null
    grep -iF "$stem-c.dll" "$name.log" | grep -i 'loaded' | tee loaders.txt
    grep -q "engine=2 .* trace=$trace_fusion " "$name.log"
    if grep -qi 'starting FEX' "$name.log"; then exit 1; fi
    if [[ $name != split && $name != writable ]]; then
        grep "^${name^^} " "$name-results.txt" | tr -d '\r' >"$name-device.$ext"
    else
        tr -d '\r' <"$name-results.txt" >"$name-device.$ext"
    fi
    sha256sum "$name.exe" "$name-native" "$name-native.$ext" "$name-device.$ext" >>hashes.txt
    if [[ $name == priority ]]; then
        # Linux signal codes and Win64 exception codes differ. Check each
        # against its own mapping and compare the common hardware fields.
        "$HEX_ROOT/scripts/summarise-x87-priority.py" priority-native.txt priority-device.txt >priority.csv
        test "$(grep -c 'fault rip=' priority.log)" -eq 60242
    elif [[ $name == unaligned ]]; then
        awk 'NF != 8 || $1 != "UNALIGNED" || $2 != int((NR-1)/192) ||
             $3 != int((NR-1)/32)%6 || $4 != int((NR-1)/4)%8 || $5 != (NR-1)%4 ||
             $6 != ($2 != 0) || length($7) != 16 || length($8) != 50 ||
             $7 $8 ~ /[^0-9a-f]/ {exit 1} END {if (NR != 576) exit 1}' unaligned-native.txt
        test "$(grep -c 'fault rip=' unaligned.log)" -eq 384
    elif [[ $name == mask ]]; then
        "$HEX_ROOT/scripts/summarise-x87-masks.py" mask-native.txt mask-device.txt | tee mask-comparison.csv
    elif [[ $name == recovery ]]; then
        awk 'NF != 4 || $1 != "RECOVERY" || $2 != NR-1 || length($3) != 16 ||
             length($4) != 50 || $3 $4 ~ /[^0-9a-f]/ {exit 1}
             END {if (NR != 40) exit 1}' recovery-native.txt
        test "$(grep -c 'fault rip=' recovery.log)" -eq 40
    elif [[ $name == exceptions ]]; then
        awk 'NF != 4 || $1 != "EXCEPTIONS" || $2 != int((NR-1)/768) ||
             $3 != (NR-1)%768*16 || length($4) != 1120 || $4 ~ /[^0-9a-f]/ {exit 1}
             END {if (NR != 15360) exit 1}' exceptions-native.txt
        "$HEX_ROOT/scripts/summarise-x87-exceptions.py" exceptions-native.txt exceptions-device.txt > exceptions.csv
    elif [[ $name == stack ]]; then
        "$HEX_ROOT/scripts/summarise-x87-stack.py" stack-native.txt stack-device.txt >stack.csv
    elif [[ $name == compare ]]; then
        "$HEX_ROOT/scripts/summarise-x87-compare.py" compare-native.txt compare-device.txt >compare.csv
    elif [[ $name == chains ]]; then
        "$HEX_ROOT/scripts/summarise-x87-chains.py" chains-native.txt chains-device.txt >chains.csv
    elif [[ $name == sahf ]]; then
        awk 'NF != 5 || $1 != "SAHF" || $2 != NR-1 || length($3) != 16 ||
             length($4) != 16 || $3 $4 $5 ~ /[^0-9a-f]/ {exit 1}
             END {if (NR != 32) exit 1}' sahf-native.txt
    elif [[ $name == environment ]]; then
        awk 'NF != 4 || $1 != "ENVIRONMENT" || $2 != int((NR-1)/65536) ||
             $3 != (NR-1)%65536 || length($4) != 458 || $4 ~ /[^0-9a-f]/ {exit 1}
             END {if (NR != 393216) exit 1}' environment-native.txt
    elif [[ $name == scaled ]]; then
        awk 'NF != 7 || $1 != "SCALED" || $2 != NR-1 || length($3) != 4 ||
             length($4) != 16 || length($5) != 16 || length($6) != 16 ||
             length($7) != 672 || $3 $4 $5 $6 $7 ~ /[^0-9a-f]/ {exit 1}
             END {if (NR != 8192) exit 1}' scaled-native.txt
        test "$(grep -c 'fault rip=' scaled.log)" -eq 384
    elif [[ $name == sums || $name == sumfault ]]; then
        if [[ $name == sumfault ]]; then
            test "$(grep -c 'fault rip=' sumfault.log)" -eq 512
        fi
        "$HEX_ROOT/scripts/summarise-x87-sums.py" "$name" "$name-native.txt" "$name-device.txt" >"$name.csv"
    elif [[ $name == decimal ]]; then
        "$HEX_ROOT/scripts/summarise-x87-decimal.py" decimal-native.txt decimal-device.txt >decimal.csv
    elif [[ $name == pointers ]]; then
        test "$(grep -c 'fault rip=' pointers.log)" -eq 768
        "$HEX_ROOT/scripts/summarise-x87-pointers.py" pointers-native.txt pointers-device.txt >pointers.csv
    elif [[ $name == guards ]]; then
        # Check eligibility for both square paths. A frame pointer would
        # force the general helper even for inputs inside the fast range.
        objdump -d guards.exe | awk '
            /fldl .*\(%rsp\)/ {loads++; next}
            /faddp|fmulp/ && loads == 2 {loads++; next}
            /fld .*%st\(0\)/ && loads == 3 {loads++; next}
            /fmulp/ && loads == 4 {loads++; next}
            /fsqrt/ && loads == 5 {loads++; next}
            /fstpl .*\(%rsp\)/ && loads == 6 {found++}
            {loads = 0}
            END {if (found != 4) exit 1}'
        "$HEX_ROOT/scripts/summarise-x87-guards.py" guards-native.txt guards-device.txt >guards.csv
    elif [[ $name == range ]]; then
        "$HEX_ROOT/scripts/summarise-x87-range.py" range-native.txt range-device.txt >range.csv
    elif [[ $name == reduce ]]; then
        awk 'NF != 4 || $1 != "REDUCE" || $2 != int((NR-1)/1536) ||
             $3 != (NR-1)%1536*16 || length($4) != 800 || $4 ~ /[^0-9a-f]/ {exit 1}
             END {if (NR != 9216) exit 1}' reduce-native.txt
    elif [[ $name == movsb ]]; then
        grep -qx 'MOVSB PASS 8840 copies, 260 faults' movsb-native.txt
        test "$(grep -c 'fault rip=' movsb.log)" -eq 260
    elif [[ $name == edit ]]; then
        "$HEX_ROOT/scripts/summarise-x87-edits.py" edit-native.txt edit-device.txt >edit.csv
        test "$(grep -c 'fault rip=' edit.log)" -eq 23936
        if [[ ${REMOTE_APC:-0} == 1 ]]; then grep -q 'max_live_threads=2$' edit.log; fi
    elif [[ $name == control ]]; then
        # A frame pointer would silently turn this into a fallback-only test.
        objdump -d control.exe | awk '
            /fldl .*\(%rsp\)/ {loads++; next}
            /faddp/ && loads == 2 {loads++; next}
            /fstpl .*\(%rsp\)/ && loads == 3 {found++}
            {loads = 0}
            END {if (!found) exit 1}'
        "$HEX_ROOT/scripts/summarise-x87-control.py" control-native.txt control-device.txt >control.csv
    elif [[ $name == legacy ]]; then
        awk 'NF != 4 || $1 != "LEGACY" || $2 != int((NR-1)/8) || $3 != (NR-1)%8 ||
             length($4) != 176 || $4 ~ /[^0-9a-f]/ {exit 1}
             END {if (NR != 72) exit 1}' legacy-native.txt
    elif [[ $name == tags ]]; then
        awk 'NF != 5 || $1 != "TAGS" || $2 != int((NR-1)/2048) || $3 != int((NR-1)/256)%8 ||
             $4 != (NR-1)%256*256 || length($5) != 1240 || $5 ~ /[^0-9a-f]/ {exit 1}
             END {if (NR != 8192) exit 1}' tags-native.txt
    elif [[ $name == tiny ]]; then
        "$HEX_ROOT/scripts/summarise-x87-tiny.py" tiny-native.txt tiny-device.txt >tiny.csv
    elif [[ $name == convert ]]; then
        "$HEX_ROOT/scripts/summarise-x87-convert.py" convert-native.txt convert-device.txt >convert.csv
        test "$(grep -c 'fault rip=' convert.log)" -eq 1604
    elif [[ $name == mmx ]]; then
        awk 'NF != 3 || $1 != "MMX" || $2 != NR-1 || length($3) != 220 ||
             $3 ~ /[^0-9a-f]/ {exit 1} END {if (NR != 16384) exit 1}' mmx-native.txt
    elif [[ $name == pair ]]; then
        # Six bands of 2,048 contiguous blocks, 16 records of 38 bytes per block.
        awk 'BEGIN {print "band,records"}
             NF != 4 || $1 != "PAIR" || $2 != int((NR-1)/2048) ||
             $3 != (NR-1)%2048*16 || length($4) != 1216 || $4 ~ /[^0-9a-f]/ {exit 1}
             NR%2048 == 0 {print $2 ",32768"}
             END {if (NR != 12288) exit 1}' pair-native.txt >pair-counts.csv
    elif [[ $name == split ]]; then
        test "$(wc -l < split-native.csv)" = 971
        test "$(grep -c 'fault rip=' split.log)" -eq 946
    elif [[ $name == stream ]]; then
        "$HEX_ROOT/scripts/summarise-x87-stream.py" stream-native.txt stream-device.txt >stream.csv
        test "$(grep -c 'exception=0xc0000005 ' stream.log)" -eq 24576
        test "$(grep -c 'exception=0xc0000090 ' stream.log)" -eq 1080
        test "$(grep -c 'fault rip=' stream.log)" -eq 25656
    elif [[ $name == words ]]; then
        awk 'NF != 5 || $1 != "WORDS" || $2 != int((NR-1)/65536) ||
             $3 != (NR-1)%65536 || length($4) != 4 || length($5) != 4 ||
             $4 $5 ~ /[^0-9a-f]/ {exit 1}
             END {if (NR != 393216) exit 1}' words-native.txt
        test "$(grep -c 'fault rip=' words.log)" -eq 0
    elif [[ $name == fploop ]]; then
        test "$(wc -l < fploop-native.txt)" -eq 228
        test "$(grep -c 'fault rip=' fploop.log)" -eq 20
    else
        grep -qx 'PASS 303 writable placements' writable-native.txt
    fi
    if [[ $name != priority ]]; then cmp "$name-native.$ext" "$name-device.$ext"; fi
    echo "Native and translated x87 $name records agree"
    exit 0
fi
if [[ ${CHECK_LOG_ONLY:-0} == 1 ]]; then
    ./trans-native --boundaries >log-native.txt
    timeout 240 adb -d shell "sh $remote/run.sh hex-v2 'C:\\cross\\trans.exe' 1 $stem-c.dll --boundaries >$remote/results.txt" >wide.log 2>&1
    adb -d pull "$remote/results.txt" wide-results.txt >/dev/null
    grep -iF "$stem-c.dll" wide.log | grep -i 'loaded' | tee loaders.txt
    grep -q 'engine=2 ' wide.log
    if grep -qi 'starting FEX' wide.log; then exit 1; fi
    grep '^LOG ' wide-results.txt | tr -d '\r' >log-device.txt
    sha256sum log-native.txt log-device.txt >>hashes.txt
    "$HEX_ROOT/scripts/summarise-x87-log.py" . --boundaries --strict | tee log-comparison.csv
    exit 0
fi
if [[ ${CHECK_EXP_ONLY:-0} == 1 || ${CHECK_TAN_ONLY:-0} == 1 || ${CHECK_SINCOS_ONLY:-0} == 1 || ${CHECK_ATAN_ONLY:-0} == 1 || ${CHECK_ATAN_BOUNDARIES_ONLY:-0} == 1 ]]; then
    band_size=65536
    lines=6144
    args=()
    if [[ ${CHECK_ATAN_BOUNDARIES_ONLY:-0} == 1 ]]; then args=(--boundaries); fi
    if [[ ${CHECK_ATAN_ONLY:-0} == 1 || ${CHECK_ATAN_BOUNDARIES_ONLY:-0} == 1 ]]; then
        stem_op=atan
        src=$HEX_ROOT/crates/hex-omen/atan-rounding.c
        stride=64
        width=1536
        band_size=131072
        lines=16384
        op=FPATAN
    elif [[ ${CHECK_SINCOS_ONLY:-0} == 1 ]]; then
        stem_op=sincos
        src=$HEX_ROOT/crates/hex-omen/sincos-rounding.c
        stride=16
        width=1472
        lines=12288
        op=FSIN/FCOS/FSINCOS
    elif [[ ${CHECK_TAN_ONLY:-0} == 1 ]]; then
        stem_op=tan
        src=$HEX_ROOT/crates/hex-omen/tangent-rounding.c
        stride=32
        width=1408
        op=FPTAN
    else
        stem_op=exp
        src=$HEX_ROOT/crates/hex-omen/exp-rounding.c
        stride=64
        width=1536
        op=F2XM1
    fi
    gcc -O2 "$src" -o "$stem_op-native"
    "./$stem_op-native" "${args[@]}" > "$stem_op-native.txt"
    x86_64-w64-mingw32-clang -O2 -D__USE_MINGW_ANSI_STDIO=0 "$src" -o "$stem_op.exe"
    adb -d push "$stem_op.exe" "$remote/" >/dev/null
    timeout 120 adb -d shell "sh $remote/run.sh hex-v2 'C:\\cross\\$stem_op.exe' 1 $stem-c.dll ${args[*]} >$remote/results.txt" >"$stem_op.log" 2>&1
    adb -d pull "$remote/results.txt" "$stem_op-results.txt" >/dev/null
    grep -iF "$stem-c.dll" "$stem_op.log" | grep -i 'loaded' | tee loaders.txt
    grep -q 'engine=2 ' "$stem_op.log"
    if grep -qi 'starting FEX' "$stem_op.log"; then exit 1; fi
    grep "^${stem_op^^} " "$stem_op-results.txt" | tr -d '\r' > "$stem_op-device.txt"
    sha256sum "$stem_op.exe" "$stem_op-native" "$stem_op-native.txt" "$stem_op-device.txt" >> hashes.txt
    awk -v band_size="$band_size" -v lines="$lines" -v stride="$stride" -v width="$width" -v tag="${stem_op^^}" '
         NF != 4 || $1 != tag || length($4) != width || $4 !~ /^[a-f0-9]+$/ ||
         $2 != int((NR-1)*stride/band_size) || $3 != ((NR-1)*stride%band_size) {exit 1}
         END {if (NR != lines) exit 1}' "$stem_op-native.txt"
    if [[ $stem_op == atan ]]; then
        "$HEX_ROOT/scripts/summarise-x87-atan.py" . --strict | tee atan-comparison.csv
        exit 0
    fi
    cmp "$stem_op-native.txt" "$stem_op-device.txt"
    echo "$((lines*stride)) $op results and status words agree"
    exit 0
fi
# One representative CPU per frequency group on the Pixel 7 Pro.
# Observe the launcher's main thread after exec, including any mask change.
if [[ ${AFFINITY_ONLY:-0} == 1 || ${CROSS_AFFINITY_ONLY:-0} == 1 ]]; then
    cat > pinned.sh <<'SH'
#!/system/bin/sh
set -eu
cpu=$1
shift
mask=$(printf '%x' "$((1 << cpu))")
# Keep buffered guest output separate from Wine diagnostics and polls.
taskset "$mask" sh "$@" >"$0.output" &
pid=$!
observed=0
while [ -r "/proc/$pid/status" ]; do
    name=$(cat "/proc/$pid/comm" 2>/dev/null || true)
    if [ -n "$name" ] && [ "$name" != sh ] && [ "$name" != taskset ]; then
        allowed=$(awk '/^Cpus_allowed_list:/{print $2}' "/proc/$pid/status" 2>/dev/null || true)
        if [ -n "$allowed" ]; then
            echo "OBSERVED $allowed" >&2
            observed=$((observed+1))
        fi
    fi
    sleep 0.05
done
wait "$pid"
echo "POLL_COUNT $observed" >&2
cat "$0.output"
SH
    adb -d push pinned.sh "$remote/" >/dev/null
    if [[ ${CROSS_AFFINITY_ONLY:-0} == 1 ]]; then
        # Measure entire workload invocations. Each pair uses the same
        # executable, CPU and CRT setting with a fresh process per engine.
        for cpu in 0 4 6; do
            for round in 1 2 3 4; do
                order=(reduced candidate)
                if ((round % 2 == 0)); then order=(candidate reduced); fi
                for workload in fp32_scalar_nbody fp64_scalar_matmul x87_legacy_fp; do
                    for engine in "${order[@]}"; do
                        dll=$stem-${engine:0:1}.dll
                        log=$cpu-$round-$workload-$engine.log
                        timeout 120 adb -d shell "HEX_CRT_INTRINSICS=1 sh $remote/pinned.sh $cpu $remote/run.sh hex-v2 'C:\\cross\\cross.exe' 1 $dll $workload" >"$log" 2>&1
                        grep -iF "$dll" "$log" | grep -i 'loaded' >>loaders.txt
                        grep -q 'engine=2 ' "$log"
                        if grep -qi 'starting FEX' "$log"; then exit 1; fi
                        polls=$(grep -c "^OBSERVED $cpu$" "$log" || true)
                        test "$polls" -gt 0
                        test "$polls" -eq "$(grep -c '^OBSERVED ' "$log")"
                        test "$(grep -c '^BENCH ' "$log")" -eq 1
                        grep "^BENCH $workload " "$log" | tr -d '\r' |
                            sed "s/^/$cpu $round $engine $polls /" | tee -a workloads.txt
                    done
                done
            done
        done
        "$HEX_ROOT/scripts/summarise-x87-workloads.py" . | tee workloads.csv
        exit 0
    fi
    for cpu in 0 4 6; do
        max=$(adb -d shell cat "/sys/devices/system/cpu/cpu$cpu/cpufreq/cpuinfo_max_freq")
        for round in 1 2; do
            order=(reduced candidate)
            if ((round == 2)); then order=(candidate reduced); fi
            for engine in "${order[@]}"; do
                dll=$stem-${engine:0:1}.dll
                log=$cpu-$round-$engine.log
                timeout 120 adb -d shell "sh $remote/pinned.sh $cpu $remote/run.sh hex-v2 'C:\cross\precision.exe' 1 $dll" >"$log" 2>&1
                grep -iF "$dll" "$log" | grep -i 'loaded' | tee -a loaders.txt
                grep -q 'engine=2 ' "$log"
                if grep -qi 'starting FEX' "$log"; then exit 1; fi
                grep -E '^X87 |^DIV ' "$log" | tr -d '\r' | sed "s/^/$cpu $round $engine /" >> affinity.txt
                count=$(grep -c "^OBSERVED $cpu$" "$log" || true)
                all=$(grep -c '^OBSERVED ' "$log" || true)
                echo "$cpu $round $engine $max $count $all" | tee -a masks.txt
            done
        done
    done
    "$HEX_ROOT/scripts/summarise-x87.py" . --affinity "${probe_args[@]}" | tee affinity.csv
    exit 0
fi
# Isolated TRIWIZARD smoke test using both CRT settings. One launch per
# configuration checks the CRCs, not the sustained performance distribution.
if [[ ${CHECK_CROSS_ONLY:-0} == 1 ]]; then
    cp "$(dirname "$suite")/realworld_3d_suite.exe" world.exe
    sha256sum world.exe >> hashes.txt
    adb -d push world.exe "$remote/" >/dev/null
    for engine in reduced candidate; do
        dll=$stem-${engine:0:1}.dll
        for crt in 1 0; do
            for exe in cross world; do
                log=$engine-$crt-$exe.log
                timeout 120 adb -d shell "HEX_CRT_INTRINSICS=$crt sh $remote/run.sh hex-v2 'C:\\cross\\$exe.exe' 1 $dll" > "$log" 2>&1
                grep -iF "$dll" "$log" | grep -i 'loaded' | tee -a loaders.txt
                grep -q 'engine=2 ' "$log"
                if grep -qi 'starting FEX' "$log"; then exit 1; fi
                grep '^BENCH ' "$log" | tr -d '\r' | sed "s/^/$engine $crt /" | tee -a cross-check.txt
            done
        done
    done
    python3 - <<'PY'
from pathlib import Path
import re

results = {}
for line in Path("cross-check.txt").read_text().splitlines():
    engine, crt, tag, kernel, time, crc, *_ = line.split()
    group = results.setdefault((engine, crt), {})
    if tag != "BENCH" or kernel in group or not re.fullmatch(r"crc=[a-f0-9]{16}", crc):
        raise SystemExit(line)
    group[kernel] = crc
reference = results["reduced", "1"]
if len(reference) != 17 or len(results) != 4 or any(row != reference for row in results.values()):
    raise SystemExit("Unexpected or mismatched cross-workload CRCs")
print("17 kernel checksums agree across both DLLs and CRT settings")
PY
    exit 0
fi
run_sample() {
    local engine=$1 round=$2 exe=$3 trace=$4 dll="$stem-${1:0:1}.dll" log="$2-$1-$3.log"
    local arg=
    if [[ $exe == cross ]]; then arg=x87_legacy_fp; fi
    if [[ ${CONVERSIONS_ONLY:-0} == 1 && $engine == reduced ]]; then arg=helper; fi
    adb -d shell cat /sys/class/power_supply/battery/temp >> battery.txt
    timeout 90 adb -d shell "sh $remote/run.sh hex-v2 'C:\\cross\\$exe.exe' $trace $dll $arg" > "$log" 2>&1
    if [[ $trace == 1 ]]; then grep -iF "$dll" "$log" | grep -i 'loaded' | tee -a loaders.txt; fi
    grep -q 'engine=2 ' "$log"
    if grep -qi 'starting FEX' "$log"; then exit 1; fi
    if [[ ${CALLBACKS_ONLY:-0} == 1 ]]; then
        test "$(grep -c 'fault rip=' "$log")" -eq 3072
    fi
    if [[ ${CONVERSIONS_ONLY:-0} == 1 ]]; then
        grep -qx "MODE ${arg:-hardware}" <(tr -d '\r' <"$log")
        echo "$round $engine ${arg:-hardware}" >>modes.txt
    fi
    grep -E "^BENCH |^X87 |^DIV " "$log" | tr -d '\r' | sed "s/^/$round $engine /" | tee -a samples.txt
}
# Longer AB/BA run for small arithmetic timing differences. Keep all
# inputs and trial counts identical to the two standard probe launches.
if [[ ${FOCUSED_ONLY:-0} == 1 || ${VARIANTS_ONLY:-0} == 1 || ${ARRAYS_ONLY:-0} == 1 || ${ALIASES_ONLY:-0} == 1 || ${CALLBACKS_ONLY:-0} == 1 || ${CONVERSIONS_ONLY:-0} == 1 || ${SCALAR_ADD_ONLY:-0} == 1 || ${STATUS_ONLY:-0} == 1 ]]; then
    rounds=${ROUNDS:-8}
    ((rounds >= 2 && rounds % 2 == 0))
    for round in $(seq 1 "$rounds"); do
        order=(reduced candidate)
        if ((round % 2 == 0)); then order=(candidate reduced); fi
        for engine in "${order[@]}"; do run_sample "$engine" "$round" precision 1; done
    done
    "$HEX_ROOT/scripts/summarise-x87.py" . "${probe_args[@]}" --rounds "$rounds" | tee summary.csv
    "$HEX_ROOT/scripts/summarise-x87.py" . "${probe_args[@]}" --rounds "$rounds" --per-launch >launches.csv
    exit 0
fi
for engine in reduced candidate; do run_sample "$engine" 0 cross 1; done
for round in $(seq 1 "${ROUNDS:-6}"); do
    order=(reduced candidate)
    if ((round % 2 == 0)); then order=(candidate reduced); fi
    for engine in "${order[@]}"; do
        run_sample "$engine" "$round" cross 0
        if ((round <= 2)); then run_sample "$engine" "$round" precision 0; fi
    done
done
# Check the candidate separately so exception delivery never affects the timings.
for exe in pending fault; do
    timeout 90 adb -d shell "sh $remote/run.sh hex-v2 'C:\\cross\\$exe.exe' 1 $stem-c.dll" >"$exe.log" 2>&1
    grep -iF "$stem-c.dll" "$exe.log" | grep -i 'loaded' | tee -a loaders.txt
    grep -q 'engine=2 ' "$exe.log"
    if grep -qi 'starting FEX' "$exe.log"; then exit 1; fi
    if [[ $exe == pending ]]; then
        grep -E '^[a-z-]+ [[:xdigit:]]{4} [[:xdigit:]]{4} ' pending.log | tr -d '\r' > pending-device.txt
        cmp pending-native.txt pending-device.txt
    fi
    grep -F '[HEX] fault rip=' "$exe.log" | sed "s/^/$exe /" >> exceptions.txt
    grep -c 'fault rip=' "$exe.log" | sed "s/^/$exe /" >> faults.txt
done
printf 'pending 27\nfault 12\n' | cmp - faults.txt
"$HEX_ROOT/scripts/summarise-x87.py" . --rounds "${ROUNDS:-6}" | tee summary.csv
# The reduced translator lacks these eight operations.
timeout 90 adb -d shell "sh $remote/run.sh hex-v2 'C:\\cross\\trans.exe' 1 $stem-c.dll" >trans.log 2>&1
grep -iF "$stem-c.dll" trans.log | grep -i 'loaded' | tee -a loaders.txt
grep -q 'engine=2 ' trans.log
if grep -qi 'starting FEX' trans.log; then exit 1; fi
grep '^TRANS ' trans.log | tr -d '\r' > trans-device.txt
"$HEX_ROOT/scripts/summarise-trans.py" . --strict | tee trans.csv
grep '^LOG ' trans.log | tr -d '\r' > log-device.txt
"$HEX_ROOT/scripts/summarise-x87-log.py" . --strict | tee log-comparison.csv
