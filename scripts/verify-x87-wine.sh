#!/usr/bin/env bash
# Replay the Win64 fixtures from docs/adaptive-x87.md in an isolated
# Hangover prefix. QEMU timing fields are intentionally excluded.
set -euo pipefail
source "$(dirname "$0")/env.sh"
root=$(realpath -e "${1:-$HEX_ROOT/target}")
out=${2:?new directory for QEMU results}
mkdir "$out"
out=$(realpath "$out")
export HEX_WINEPREFIX=$out/prefix
dll=$HEX_ROOT/target/hex-dll/hex.dll
test -s "$dll"
sha256sum "$dll" | cut -d' ' -f1 >"$out/dll.sha256"

# This matrix can run independently of the handset. Each executable is
# tested with and without trace fusion against the same native stream.
if [[ ${CONTINUATIONS_ONLY:-0} == 1 ]]; then
    src=$HEX_ROOT/crates/hex-rune/tests/x87-edit.c
    gcc -O2 -Wall -Wextra -Werror "$src" -o "$out/edit-native"
    "$out/edit-native" >"$out/edit-native.txt"
    native=$(sha256sum "$out/edit-native.txt" | cut -d' ' -f1)
    echo 'form,remote,linkage,trace,records,faults,exe_sha256,native_sha256,actual_sha256' >"$out/edits.csv"
    for form in ordinary extended structured; do
        for remote in 0 1; do
            for link in dynamic import; do
                flags=()
                if [[ $form != ordinary ]]; then flags+=(-DEXTENDED_CONTINUE); fi
                if [[ $form == structured ]]; then flags+=(-DSTRUCTURED_CONTINUE); fi
                if ((remote)); then flags+=(-DREMOTE_APC); fi
                if [[ $link == import ]]; then flags+=(-DSTATIC_CONTINUE -lntdll); fi
                exe=$out/$form-$remote-$link.exe
                x86_64-w64-mingw32-clang -O2 -Wall -Wextra -Werror -D__USE_MINGW_ANSI_STDIO=0 \
                    "$src" "${flags[@]}" -o "$exe"
                hash=$(sha256sum "$exe" | cut -d' ' -f1)
                for trace in 1 0; do
                    name=$out/$form-$remote-$link-$trace
                    HEX_V2_TRACE=$trace WINEDEBUG=+loaddll timeout -k 5 240 \
                        "$HEX_ROOT/scripts/run-hex-wine.sh" "$exe" >"$name.raw" 2>"$name.log"
                    cmp "$dll" "$HEX_WINEPREFIX/drive_c/windows/system32/hex.dll"
                    grep -qi 'loaded .*hex\.dll".*native' "$name.log"
                    grep -q "engine=2 .* trace=$trace " "$name.log"
                    grep -q "max_live_threads=$((remote+1))$" "$name.log"
                    if grep -qi 'starting FEX' "$name.log"; then exit 1; fi
                    faults=$(grep -c 'fault rip=' "$name.log")
                    test "$faults" -eq 23936
                    tr -d '\r' <"$name.raw" >"$name.txt"
                    "$HEX_ROOT/scripts/summarise-x87-edits.py" "$out/edit-native.txt" "$name.txt" >"$name.csv"
                    actual=$(sha256sum "$name.txt" | cut -d' ' -f1)
                    test "$native" = "$actual"
                    echo "$form,$remote,$link,$trace,23936,$faults,$hash,$native,$actual" >>"$out/edits.csv"
                    echo "PASS $form-$remote-$link-$trace"
                done
            done
        done
    done
    exit 0
fi

run_guest() {
    local dir=$root/$1 exe=$2 name=$3
    shift 3
    (cd "$dir" && sha256sum -c hashes.txt) >"$out/$name.verify"
    cmp "$dir/candidate.dll" "$dll"
    WINEDEBUG=+loaddll timeout -k 5 240 "$HEX_ROOT/scripts/run-hex-wine.sh" "$dir/$exe.exe" "$@" \
        >"$out/$name.raw" 2>"$out/$name.log"
    cmp "$dir/candidate.dll" "$HEX_WINEPREFIX/drive_c/windows/system32/hex.dll"
    grep -qi 'loaded .*hex\.dll"' "$out/$name.log"
    grep -q 'engine=2 ' "$out/$name.log"
    if grep -qi 'starting FEX' "$out/$name.log"; then exit 1; fi
    tr -d '\r' <"$out/$name.raw" >"$out/$name.txt"
}

compare_stream() {
    local dir=$1 exe=$2 name=$3
    shift 3
    run_guest "$dir" "$exe" "$name" "$@"
    grep "^${exe^^} " "$out/$name.txt" >"$out/$name.stream"
    cmp "$root/$dir/$exe-native.txt" "$out/$name.stream"
    cmp "$root/$dir/$exe-device.txt" "$out/$name.stream"
    echo "PASS $name"
}

if [[ ${STREAM_ONLY:-0} == 1 ]]; then
    for trace in 0 1; do
        HEX_V2_TRACE=$trace compare_stream new-stream-check stream "stream-$trace"
        log=$out/stream-$trace.log
        grep -q "engine=2 .* trace=$trace " "$log"
        test "$(grep -c 'fault rip=' "$log")" -eq 25656
        test "$(grep -c 'exception=0xc0000005 ' "$log")" -eq 24576
        test "$(grep -c 'exception=0xc0000090 ' "$log")" -eq 1080
        "$HEX_ROOT/scripts/summarise-x87-stream.py" "$root/new-stream-check/stream-native.txt" \
            "$out/stream-$trace.stream" >"$out/stream-$trace.csv"
    done
    exit 0
fi

if [[ ${WORDS_ONLY:-0} == 1 || -d $root/new-words-check ]]; then
    for trace in 0 1; do
        HEX_V2_TRACE=$trace compare_stream new-words-check words "words-$trace"
        grep -q "engine=2 .* trace=$trace " "$out/words-$trace.log"
        test "$(grep -c 'fault rip=' "$out/words-$trace.log")" -eq 0
        test "$(wc -l < "$out/words-$trace.stream")" -eq 393216
    done
    if [[ ${WORDS_ONLY:-0} == 1 ]]; then exit 0; fi
fi

if [[ ${ENVIRONMENT_ONLY:-0} == 1 || (${PRIORITY_ONLY:-0} != 1 && ${SCALAR_WINDOWS_ONLY:-0} != 1) ]]; then
    compare_stream new-environment-check environment environment
    HEX_V2_TRACE=0 compare_stream new-single-environment environment single-environment
    grep -q "engine=2 .* trace=1 " "$out/environment.log"
    grep -q "engine=2 .* trace=0 " "$out/single-environment.log"
    cmp "$out/environment.stream" "$out/single-environment.stream"
    if [[ ${ENVIRONMENT_ONLY:-0} == 1 ]]; then exit 0; fi
    compare_stream new-sahf-check sahf sahf
fi

# Preserve the platform-specific codes. Compare full Windows records to
# the handset and independently check them against native Linux state.
if [[ ${SCALAR_WINDOWS_ONLY:-0} != 1 ]]; then
    for trace in 1 0; do
        dir=new-priority-check
        name=priority
        if ((trace == 0)); then dir=new-single-priority; name=single-priority; fi
        HEX_V2_TRACE=$trace run_guest "$dir" priority "$name"
        grep -q "engine=2 .* trace=$trace " "$out/$name.log"
        test "$(grep -c 'fault rip=' "$out/$name.log")" -eq 60242
        grep '^PRIORITY ' "$out/$name.txt" >"$out/$name.stream"
        cmp "$root/$dir/priority-device.txt" "$out/$name.stream"
        "$HEX_ROOT/scripts/summarise-x87-priority.py" "$root/$dir/priority-native.txt" \
            "$out/$name.stream" >"$out/$name.csv"
        cmp "$root/$dir/priority.csv" "$out/$name.csv"
        echo "PASS $name"
    done
    cmp "$out/priority.stream" "$out/single-priority.stream"
    if [[ ${PRIORITY_ONLY:-0} == 1 ]]; then exit 0; fi
    compare_stream new-unaligned-check unaligned unaligned
    HEX_V2_TRACE=0 compare_stream new-single-unaligned unaligned single-unaligned
    grep -q 'engine=2 .* trace=1 ' "$out/unaligned.log"
    grep -q 'engine=2 .* trace=0 ' "$out/single-unaligned.log"
    for log in unaligned single-unaligned; do
        test "$(grep -c 'fault rip=' "$out/$log.log")" -eq 384
    done
fi

# Repeat the comparison and scalar tests with and without trace fusion. In particular,
# the speculative NaN replay edge is absent from exact-only translations.
for exe in sums sumfault chains compare scaled; do
    compare_stream "new-$exe-check" "$exe" "$exe"
    grep -q 'engine=2 .* trace=1 ' "$out/$exe.log"
    if [[ $exe == scaled ]]; then
        test "$(grep -c 'fault rip=' "$out/scaled.log")" -eq 384
    elif [[ $exe == chains || $exe == compare ]]; then
        "$HEX_ROOT/scripts/summarise-x87-$exe.py" "$root/new-$exe-check/$exe-native.txt" \
            "$out/$exe.stream" >"$out/$exe.csv"
    else
        "$HEX_ROOT/scripts/summarise-x87-sums.py" "$exe" "$root/new-$exe-check/$exe-native.txt" \
            "$out/$exe.stream" >"$out/$exe.csv"
    fi
    if [[ $exe != scaled ]]; then cmp "$root/new-$exe-check/$exe.csv" "$out/$exe.csv"; fi
    HEX_V2_TRACE=0 compare_stream "new-single-$exe" "$exe" "single-$exe"
    grep -q 'engine=2 .* trace=0 ' "$out/single-$exe.log"
    cmp "$out/single-$exe.stream" "$out/$exe.stream"
done
test "$(grep -c 'fault rip=' "$out/single-scaled.log")" -eq 384
for log in sumfault single-sumfault; do
    test "$(grep -c 'fault rip=' "$out/$log.log")" -eq 512
done
if [[ ${SCALAR_WINDOWS_ONLY:-0} == 1 ]]; then
    exit 0
fi

run_guest new-x87-run pending pending
cmp "$out/pending.txt" "$root/new-x87-run/pending-native.txt"
test "$(grep -c 'fault rip=' "$out/pending.log")" -eq 27
run_guest new-x87-run fault fault
test "$(grep -c 'fault rip=' "$out/fault.log")" -eq 12
echo 'PASS delayed exceptions and state recovery'
for dir in new-variants new-x87-run new-arrays new-aliases new-callbacks new-conversions new-scalar-add new-status; do
    run_guest "$dir" precision "$dir"
    cmp <(sed 's/ms=[^ ]* //' "$out/$dir.txt") <(sed 's/ms=[^ ]* //' "$root/$dir/native.txt")
    if [[ $dir == new-callbacks ]]; then
        test "$(grep -c 'fault rip=' "$out/$dir.log")" -eq 3072
    fi
    echo "PASS $dir"
done
run_guest new-conversions precision conversions-helper helper
cmp <(sed 's/ms=[^ ]* //' "$out/conversions-helper.txt") \
    <(sed 's/ms=[^ ]* //' "$root/new-conversions/helper-native.txt")
echo "PASS conversions using the exact helper"
run_guest new-x87-run trans trans
grep '^TRANS ' "$out/trans.txt" | cut -d' ' -f1-10 >"$out/trans.stream"
for engine in native device; do
    cut -d' ' -f1-10 "$root/new-x87-run/trans-$engine.txt" | cmp - "$out/trans.stream"
    grep '^LOG ' "$out/trans.txt" | cmp - "$root/new-x87-run/log-$engine.txt"
done
echo 'PASS short fixture and logarithms'
compare_stream new-tan-check tan tangent
compare_stream new-exp-check exp exponential
compare_stream new-sincos-check sincos sincos
compare_stream new-atan-check atan angles
compare_stream new-atan-boundaries atan boundaries --boundaries
run_guest new-log-check trans wide --boundaries
for engine in native device; do
    grep '^LOG ' "$out/wide.txt" | cmp - "$root/new-log-check/log-$engine.txt"
done
echo 'PASS logarithm boundaries'
compare_stream new-mask-check mask masks
compare_stream new-reduce-check reduce reduce
compare_stream new-decimal-check decimal decimal
"$HEX_ROOT/scripts/summarise-x87-decimal.py" "$root/new-decimal-check/decimal-native.txt" "$out/decimal.stream" >"$out/decimal.csv"
cmp "$root/new-decimal-check/decimal.csv" "$out/decimal.csv"
compare_stream new-pointers-check pointers pointers
"$HEX_ROOT/scripts/summarise-x87-pointers.py" "$root/new-pointers-check/pointers-native.txt" "$out/pointers.stream" >"$out/pointers.csv"
cmp "$root/new-pointers-check/pointers.csv" "$out/pointers.csv"
compare_stream new-guards-check guards guards
"$HEX_ROOT/scripts/summarise-x87-guards.py" "$root/new-guards-check/guards-native.txt" "$out/guards.stream" >"$out/guards.csv"
cmp "$root/new-guards-check/guards.csv" "$out/guards.csv"
compare_stream new-range-check range range
"$HEX_ROOT/scripts/summarise-x87-range.py" "$root/new-range-check/range-native.txt" "$out/range.stream" >"$out/range.csv"
cmp "$root/new-range-check/range.csv" "$out/range.csv"
compare_stream new-stack-check stack stack
"$HEX_ROOT/scripts/summarise-x87-stack.py" "$root/new-stack-check/stack-native.txt" "$out/stack.stream" >"$out/stack.csv"
cmp "$root/new-stack-check/stack.csv" "$out/stack.csv"
compare_stream new-exceptions-check exceptions exceptions
compare_stream new-recovery recovery recovery
test "$(grep -c 'fault rip=' "$out/recovery.log")" -eq 40
compare_stream new-edit-check edit edit
"$HEX_ROOT/scripts/summarise-x87-edits.py" "$root/new-edit-check/edit-native.txt" "$out/edit.stream" >"$out/edit.csv"
cmp "$root/new-edit-check/edit.csv" "$out/edit.csv"
test "$(grep -c 'fault rip=' "$out/edit.log")" -eq 23936
compare_stream new-control-check control control
"$HEX_ROOT/scripts/summarise-x87-control.py" "$root/new-control-check/control-native.txt" "$out/control.stream" >"$out/control.csv"
cmp "$root/new-control-check/control.csv" "$out/control.csv"
compare_stream new-movsb-check movsb movsb
test "$(grep -c 'fault rip=' "$out/movsb.log")" -eq 260
compare_stream new-legacy-check legacy legacy
compare_stream new-tags-check tags tags
compare_stream new-mmx-check mmx mmx
compare_stream new-convert-check convert convert
compare_stream new-tiny-check tiny tiny
"$HEX_ROOT/scripts/summarise-x87-tiny.py" "$root/new-tiny-check/tiny-native.txt" "$out/tiny.stream" >"$out/tiny.csv"
cmp "$root/new-tiny-check/tiny.csv" "$out/tiny.csv"
"$HEX_ROOT/scripts/summarise-x87-convert.py" "$root/new-convert-check/convert-native.txt" "$out/convert.stream" >"$out/convert.csv"
for exe in control edit mmx convert tiny range guards pointers decimal stack; do
    HEX_V2_TRACE=0 compare_stream "new-single-$exe" "$exe" "single-$exe"
    grep -q 'engine=2 .* trace=0 ' "$out/single-$exe.log"
    cmp "$out/single-$exe.stream" "$out/$exe.stream"
done
test "$(grep -c 'fault rip=' "$out/single-edit.log")" -eq 23936
for log in pointers single-pointers; do
    test "$(grep -c 'fault rip=' "$out/$log.log")" -eq 768
done
for log in convert single-convert; do
    test "$(grep -c 'fault rip=' "$out/$log.log")" -eq 1604
done
compare_stream new-pair-check pair pairs
run_guest new-split-check split split
cmp "$out/split.txt" "$root/new-split-check/split-native.csv"
cmp "$out/split.txt" "$root/new-split-check/split-device.csv"
case $(wc -l < "$out/split.txt") in
    955) split_faults=930 ;; # Earlier captures without displacement cases
    971) split_faults=946 ;;
    *) echo "Unexpected split test size" >&2; exit 1 ;;
esac
test "$(grep -c 'fault rip=' "$out/split.log")" -eq "$split_faults"
echo 'PASS page boundary faults'
run_guest new-writable-check writable writable
cmp "$out/writable.txt" "$root/new-writable-check/writable-native.txt"
cmp "$out/writable.txt" "$root/new-writable-check/writable-device.txt"
echo 'PASS writable page boundaries'
