#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
source scripts/env.sh
ulimit -c 0
out=target/hex-dll
scripts/build-dll.sh --features trace
engine=${HEX_ENGINE:-v2}
for test in bridge fault; do
    flags=()
    if [[ $engine == v2 ]]; then flags+=(-DV2); fi
    if [[ $test == fault ]]; then flags+=(-DFAULT); fi
    x86_64-w64-mingw32-clang -nostdlib -Wl,-e,start "${flags[@]}" \
        crates/hex-rune/tests/bridge.S -lkernel32 -o "$out/$test.exe"
    WINEDEBUG=+loaddll timeout -k 5 90 scripts/run-hex-wine.sh "$out/$test.exe" \
        >"$out/$test.out" 2>"$out/$test.log"
    printf 'hello\r\n' | cmp - "$out/$test.out"
    grep -Fm1 '[HEX] EC continuation' "$out/$test.log"
done
test "$(grep -Fc '[HEX] BeginSimulation' "$out/fault.log")" -eq 12
if [[ $engine == v2 ]]; then
    test "$(grep -Fc '[HEX] fault pins=[8, 0, 1, 27, 15, 29, 25, 26, 2, 3, 4, 5, 19, 20, 21, 22]' "$out/fault.log")" -eq 12
    echo 'PASS: 12 v2 faults checked all GPRs, all 128-bit XMMs and EFLAGS'
    x86_64-w64-mingw32-clang -nostdlib -Wl,-e,start -DV2 -DFAULT -DXADD_FAULT \
        crates/hex-rune/tests/bridge.S -lkernel32 -o "$out/xadd.exe"
    WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/xadd.exe" >"$out/xadd.out" 2>"$out/xadd.log"
    printf 'hello\r\n' | cmp - "$out/xadd.out"
    test "$(grep -Fc '[HEX] BeginSimulation' "$out/xadd.log")" -eq 12
    echo 'PASS: 12 read-only XADD faults preserved every pre-store register and flag'
    # Verify MinGW CRT formatting and x87 callback recovery with inline CRT calls.
    gcc -O2 crates/hex-rune/tests/x87-callbacks.c -o "$out/callbacks-native"
    "$out/callbacks-native" >"$out/callbacks-native.out"
    x86_64-w64-mingw32-clang -O2 crates/hex-rune/tests/x87-callbacks.c -o "$out/callbacks.exe"
    HEX_CRT_INTRINSICS=1 WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/callbacks.exe" \
        >"$out/callbacks.out" 2>"$out/callbacks.log"
    test "$(grep -Fc '[HEX] BeginSimulation' "$out/callbacks.log")" -eq 3072
    tr -d '\r' <"$out/callbacks.out" | sed 's/ms=[^ ]* //' |
        cmp - <(sed 's/ms=[^ ]* //' "$out/callbacks-native.out")
    echo 'PASS: 3072 x87 callbacks with MinGW formatting and inline CRT calls'
    # Exercise static PE import path for NtContinue, NtContinueEx, and cross-thread APCs.
    gcc -O2 crates/hex-rune/tests/x87-edit.c -o "$out/edit-native"
    "$out/edit-native" >"$out/edit-native.out"
    x86_64-w64-mingw32-clang -O2 -DSTATIC_CONTINUE -D__USE_MINGW_ANSI_STDIO=0 \
        crates/hex-rune/tests/x87-edit.c -lntdll -o "$out/edit-import.exe"
    WINEDEBUG=-all timeout -k 5 180 scripts/run-hex-wine.sh "$out/edit-import.exe" \
        >"$out/edit-import.out" 2>"$out/edit-import.log"
    test "$(grep -Fc '[HEX] BeginSimulation' "$out/edit-import.log")" -eq 23936
    scripts/summarise-x87-edits.py "$out/edit-native.out" "$out/edit-import.out" >"$out/edit-import.csv"
    echo 'PASS: 23936 edited x87 images with statically imported NtContinue'
    if grep -Fq '[HEX] extended continuation ' "$out/edit-import.log"; then
        x86_64-w64-mingw32-clang -O2 -DSTATIC_CONTINUE -DEXTENDED_CONTINUE -DSTRUCTURED_CONTINUE \
            -DREMOTE_APC -D__USE_MINGW_ANSI_STDIO=0 crates/hex-rune/tests/x87-edit.c \
            -lntdll -o "$out/edit-ex.exe"
        WINEDEBUG=-all timeout -k 5 180 scripts/run-hex-wine.sh "$out/edit-ex.exe" \
            >"$out/edit-ex.out" 2>"$out/edit-ex.log"
        test "$(grep -Fc '[HEX] BeginSimulation' "$out/edit-ex.log")" -eq 23936
        grep -q 'max_live_threads=2$' "$out/edit-ex.log"
        scripts/summarise-x87-edits.py "$out/edit-native.out" "$out/edit-ex.out" >"$out/edit-ex.csv"
        echo 'PASS: 23936 edited images using imported NtContinueEx and cross-thread APCs'
    else
        echo 'UNRUN: NtContinueEx was not resolved on this Wine build'
    fi
    gcc -O2 crates/hex-rune/tests/x87-pending.c -o "$out/x87-native"
    "$out/x87-native" >"$out/x87-native.out"
    x86_64-w64-mingw32-clang -O2 -D__USE_MINGW_ANSI_STDIO=0 crates/hex-rune/tests/x87-pending.c \
        -o "$out/x87-pending.exe"
    WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/x87-pending.exe" \
        >"$out/x87-pending.out" 2>"$out/x87-pending.log"
    tr -d '\r' <"$out/x87-pending.out" | cmp - "$out/x87-native.out"
    test "$(grep -Fc '[HEX] BeginSimulation' "$out/x87-pending.log")" -eq 27
    echo 'PASS: 27 delayed x87 exceptions with exact instruction and data addresses match native x86-64'
    gcc -O2 crates/hex-rune/tests/x87-fploop.c -o "$out/x87-fploop-native"
    "$out/x87-fploop-native" >"$out/x87-fploop-native.out"
    x86_64-w64-mingw32-clang -O2 -D__USE_MINGW_ANSI_STDIO=0 crates/hex-rune/tests/x87-fploop.c \
        -o "$out/x87-fploop.exe"
    HEX_STRICT_NAN=1 WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/x87-fploop.exe" \
        >"$out/x87-fploop.out" 2>"$out/x87-fploop.log"
    tr -d '\r' <"$out/x87-fploop.out" | cmp - "$out/x87-fploop-native.out"
    test "$(grep -Fc '[HEX] BeginSimulation' "$out/x87-fploop.log")" -eq 20
    echo 'PASS: 228 guarded speculative FP loop cases (20 page-boundary faults) match native x86-64'
    HEX_V2_TRACE=0 WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/bridge.exe" >"$out/smc.out" 2>"$out/smc.log"
    printf 'hello\r\n' | cmp - "$out/smc.out"
    grep -E 'engine=2 chain=1 ibc=1 .*trace=0' "$out/smc.log"
    grep -E 'chains_patched=[1-9]' "$out/smc.log"
    echo 'PASS: direct and indirect entry after a one-byte flush'
    x86_64-w64-mingw32-clang -O2 -mavx2 -mfma -mxsave -mxsaveopt -mxsavec -maes -mpclmul \
        crates/hex-rune/tests/avx2_xsave_seh.c -o "$out/avx2_xsave_seh.exe"
    WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/avx2_xsave_seh.exe" \
        >"$out/avx2_xsave_seh.out" 2>"$out/avx2_xsave_seh.log"
    grep -Fq 'PASS_AVX2_XSAVE_SEH' "$out/avx2_xsave_seh.out"
    echo 'PASS: AVX2/FMA3, CPUID 0x0d, XGETBV, XSAVE/XSAVEOPT/XSAVEC/XRSTOR, fault-suppressed maskmov/gather and SEH YMM0-15 round-trip'
    x86_64-w64-mingw32-clang -O2 crates/hex-rune/tests/pic_indirect.c -o "$out/pic_indirect.exe"
    WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/pic_indirect.exe" \
        >"$out/pic_indirect.out" 2>"$out/pic_indirect.log"
    grep -Fq 'PASS_PIC_INDIRECT' "$out/pic_indirect.out"
    grep -E 'pic_sites=[1-9][0-9]* pic_1way=[1-9][0-9]* pic_2way=[1-9][0-9]* pic_3way=[1-9][0-9]* pic_frozen=[1-9][0-9]*' "$out/pic_indirect.log"
    HEX_INDIRECT_PIC=0 WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/pic_indirect.exe" \
        >"$out/pic_indirect_off.out" 2>"$out/pic_indirect_off.log"
    grep -Fq 'PASS_PIC_INDIRECT' "$out/pic_indirect_off.out"
    ! grep -Fq 'pic_sites=' "$out/pic_indirect_off.log"
    echo 'PASS: 1-3 way indirect PIC, megamorphic freeze, RAS overflow, flag preservation, SMC unlink/relink, SEH priority, MT stress, and HEX_INDIRECT_PIC=0 toggle'
    x86_64-w64-mingw32-clang -O2 crates/hex-rune/tests/crt_qpc.c -o "$out/crt_qpc.exe"
    WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/crt_qpc.exe" \
        >"$out/crt_qpc.out" 2>"$out/crt_qpc.log"
    grep -Fq 'PASS_CRT_QPC' "$out/crt_qpc.out"
    HEX_CRT_INTRINSICS=0 WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/crt_qpc.exe" \
        >"$out/crt_qpc_off.out" 2>"$out/crt_qpc_off.log"
    grep -Fq 'PASS_CRT_QPC' "$out/crt_qpc_off.out"
    echo 'PASS: inline QPC/QPF, static MSVC CRT stubs, IAT/SMC revocation, SEH #AV, MT stress, and HEX_CRT_INTRINSICS=0 opt-out'
elif [[ $engine != stage2 && $engine != spell && ${HEX_CHARM_REGPIN:-1} == 1 && ${HEX_CHARM_TRACE:-1} == 1 ]]; then
    test "$(grep -Ec '^\[HEX\] fault pins=\[([0-9]+, ){3}(20|21|22|25|26|27),' "$out/fault.log")" -eq 12
    echo 'PASS: all 12 faults recovered pinned RBX'
fi
echo 'PASS: 12 consecutive translated faults, guest handler and BeginSimulation resumes'

WINEDEBUG=+loaddll timeout -k 5 90 scripts/run-hex-wine.sh .cache/smoke/hello.exe \
    >"$out/hello.out" 2>"$out/hello.log"
printf 'Hello from HEX\r\n' | cmp - "$out/hello.out"
python3 - "$out/hello.log" .cache/smoke/hello.exe <<'PY'
import os
import re
import struct
import sys
from pathlib import Path
log = Path(sys.argv[1]).read_text(errors="replace")
image = Path(sys.argv[2]).read_bytes()
pe, = struct.unpack_from("<I", image, 0x3c)
rva, = struct.unpack_from("<I", image, pe+24+16)
base = int(re.search(r'hello\.exe" at ([a-fA-F0-9]+)', log).group(1), 16)
assert "fex.dll" not in log.lower() and "starting fex" not in log.lower()
assert log.index('hex.dll" at') < log.index('[HEX] ProcessInit')
calls = [line for line in log.splitlines() if line.startswith("[HEX]")]
assert calls[0] == "[HEX] ProcessInit"
v2 = os.getenv("HEX_ENGINE", "v2") in ("", "v2")
diag = v2 and os.getenv("HEX_V2_DIAG_UNSAFE_NO_BARRIERS") == "1"
warning = "[HEX] WARNING: HEX_V2_DIAG_UNSAFE_NO_BARRIERS=1 (diagnostic only, not TSO-safe)"
assert calls.count(warning) == int(diag)
if diag:
    assert calls.pop(1) == warning
if v2:
    # Both imported continuations must resolve before the first CPU probe.
    if calls[2].startswith("[HEX] extended continuation "):
        assert re.fullmatch(r"\[HEX\] extended continuation 0x[1-9a-f][0-9a-f]* -> 0x[1-9a-f][0-9a-f]*", calls.pop(2))
    entries = [re.fullmatch(r"\[HEX\] continuation (0x[0-9a-f]+) -> (0x[0-9a-f]+)", calls.pop(1))
               for _ in range(2)]
    assert all(entries)
    for field in (1, 2):
        addresses = {int(entry[field], 16) for entry in entries}
        assert len(addresses) == 2 and 0 not in addresses
    print("PASS: resolved distinct NtContinue and RtlRestoreContext entries")
assert f"diag_no_barriers={int(diag)} host_arm64_features=" in log
for i in range(64):
    assert calls[i+1].startswith(f"[HEX] BTCpu64IsProcessorFeaturePresent({i}) = ")
assert calls[65] == "[HEX] ThreadInit"
assert calls[66].startswith(f"[HEX] ExitToX64 rip={base+rva:#x} ")
assert "[HEX] ProcessTerm process=0x0 post=0 status=0x0" in log
print(f"PASS: hello.exe base {base:#x} + entry RVA {rva:#x} = {base+rva:#x}")
print("PASS: ProcessInit, probes 0..63, ThreadInit, ExitToX64, Hello from HEX, exit 0")
PY

rm -f "$PWD/$out/hello.jitmap"
HEX_JIT_MAP="$PWD/$out/hello.jitmap" WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh .cache/smoke/hello.exe \
    >"$out/hello_jm.out" 2>"$out/hello_jm.log"
printf 'Hello from HEX\r\n' | cmp - "$out/hello_jm.out"
python3 - "$PWD/$out/hello.jitmap" .cache/smoke/hello.exe <<'PY'
import re
import struct
import sys
from pathlib import Path
lines = [l.strip() for l in Path(sys.argv[1]).read_text().splitlines() if l.strip()]
assert lines, "HEX_JIT_MAP produced empty file"
image = Path(sys.argv[2]).read_bytes()
pe, = struct.unpack_from("<I", image, 0x3c)
entry_rva, = struct.unpack_from("<I", image, pe + 24 + 16)
pat = re.compile(r'^([0-9a-f]+) ([0-9a-f]+) guest:0x([0-9a-f]+)(?: main\+0x([0-9a-f]+))? (hot|cold) insns=(\d+) blocks=(\d+)$')
saw_entry = False
for l in lines:
    m = pat.match(l)
    assert m, f"malformed jitmap line: {l!r}"
    host_addr = int(m.group(1), 16)
    host_len = int(m.group(2), 16)
    assert host_addr > 0 and host_len > 0
    if m.group(4) is not None and int(m.group(4), 16) == entry_rva and m.group(5) == "hot":
        saw_entry = True
assert saw_entry, f"entry RVA {entry_rva:#x} missing from HEX_JIT_MAP ({len(lines)} lines)"
print(f"PASS: HEX_JIT_MAP emitted {len(lines)} valid perf-map records including entry main+{entry_rva:#x}")
PY
rm -f "$out/hello.jitmap"
test ! -e "$out/hello.jitmap"

printf 'LIBRARY adjustor.dll\nEXPORTS\n    forward\n' > "$out/adjustor.def"
arm64ec-w64-mingw32-clang -shared -nostdlib -Wl,-e,hex_start \
    crates/hex-rune/tests/adjustor.S "$out/metadata.obj" "$out/adjustor.def" \
    -lmingwex -o "$out/adjustor.dll"
llvm-dlltool -m i386:x86-64 -d "$out/adjustor.def" -l "$out/adjustor.lib"
x86_64-w64-mingw32-clang -nostdlib -Wl,-e,start crates/hex-rune/tests/forward.S \
    "$out/adjustor.lib" -o "$out/forward.exe"
WINEDEBUG=+loaddll timeout -k 5 90 scripts/run-hex-wine.sh "$out/forward.exe" \
    >"$out/forward.out" 2>"$out/forward.log"
test "$(grep -Fc '[HEX] DispatchJump' "$out/forward.log")" -eq 2
echo 'PASS: synthetic EC adjustor forwarded to guest and EC destinations'

x86_64-w64-mingw32-clang -O1 -nostdlib -Wl,-e,start crates/hex-rune/tests/threads.c \
    -lkernel32 -lclang_rt.builtins-x86_64 -o "$out/threads.exe"
WINEDEBUG=+loaddll timeout -k 5 90 scripts/run-hex-wine.sh "$out/threads.exe" \
    >"$out/threads.out" 2>"$out/threads.log"
grep -F 'threads=5' "$out/threads.log"
echo 'PASS: four guest threads, stack probes, 20000 atomic increments and exit codes'

x86_64-w64-mingw32-clang++ -O1 -static -fexceptions crates/hex-rune/tests/exception.cpp \
    -o "$out/exception.exe"
WINEDEBUG=+loaddll timeout -k 5 90 scripts/run-hex-wine.sh "$out/exception.exe" \
    >"$out/exception.out" 2>"$out/exception.log"
test "$(grep -Fc '[HEX] BeginSimulation' "$out/exception.log")" -eq 32
echo 'PASS: 16 C++ throws, destructor clean-up, catches and 32 guest context restores'
