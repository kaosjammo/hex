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
    x86_64-w64-mingw32-clang -nostdlib -Wl,-e,start crates/hex-rune/tests/x87-fault.S \
        -lkernel32 -o "$out/x87-fault.exe"
    WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/x87-fault.exe" \
        >"$out/x87-fault.out" 2>"$out/x87-fault.log"
    test "$(grep -Fc '[HEX] BeginSimulation' "$out/x87-fault.log")" -eq 12
    echo 'PASS: 12 x87 load, store, pending exception and state image faults through NtContinue'
    HEX_V2_INLINE_IBC=0 WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/x87-fault.exe" \
        >"$out/x87-uncached.out" 2>"$out/x87-uncached.log"
    grep -Eq 'engine=2 chain=[01] ibc=0 ' "$out/x87-uncached.log"
    test "$(grep -Fc '[HEX] BeginSimulation' "$out/x87-uncached.log")" -eq 12
    echo 'PASS: 12 x87 fault resumes with the inline branch cache disabled'
    # Keep MinGW's own formatter here. It calls strlen and then uses
    # image-relative guest addresses after an inline return.
    gcc -O2 crates/hex-rune/tests/x87-callbacks.c -o "$out/callbacks-native"
    "$out/callbacks-native" >"$out/callbacks-native.out"
    x86_64-w64-mingw32-clang -O2 crates/hex-rune/tests/x87-callbacks.c -o "$out/callbacks.exe"
    HEX_CRT_INTRINSICS=1 WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/callbacks.exe" \
        >"$out/callbacks.out" 2>"$out/callbacks.log"
    test "$(grep -Fc '[HEX] BeginSimulation' "$out/callbacks.log")" -eq 3072
    tr -d '\r' <"$out/callbacks.out" | sed 's/ms=[^ ]* //' |
        cmp - <(sed 's/ms=[^ ]* //' "$out/callbacks-native.out")
    echo 'PASS: 3072 x87 callbacks with MinGW formatting and inline CRT calls'
    # The USB fixture resolves NtContinue dynamically. Also exercise the
    # normal PE import path, including a rejected call before a valid resume.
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
    HEX_V2_TRACE=0 WINEDEBUG=-all timeout -k 5 90 scripts/run-hex-wine.sh "$out/bridge.exe" >"$out/smc.out" 2>"$out/smc.log"
    printf 'hello\r\n' | cmp - "$out/smc.out"
    grep -E 'engine=2 chain=1 ibc=1 .*trace=0' "$out/smc.log"
    grep -E 'chains_patched=[1-9]' "$out/smc.log"
    echo 'PASS: direct and indirect entry after a one-byte flush'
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
