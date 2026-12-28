#!/usr/bin/env bash
# Verify generated instructions as well as the static DLL objects.
set -euo pipefail
source "$(dirname "$0")/env.sh"
cd "$HEX_ROOT"
cargo build -p hex-omen --target aarch64-unknown-linux-gnu
out=$(mktemp -d "$HEX_ROOT/target/.omen.XXXXXX")
trap 'rm -rf -- "$out"' EXIT
OMEN_DUMP_CODE="$out/jit.bin" cargo run -p hex-omen -- --verify-all
llvm-objcopy -I binary -O elf64-littleaarch64 \
    --rename-section .data=.text,alloc,load,readonly,code,contents "$out/jit.bin" "$out/jit.o"
llvm-objdump -d --no-show-raw-insn "$out/jit.o" | python3 -c '
import re
import sys
bad = re.compile(r"\b(?:[wx](?:13|14|18|23|24|28)|[vqdshb](?:1[6-9]|2\d|3[01]))\b|<unknown>")
total = 0
for line in sys.stdin:
    match = re.match(r"^\s*[0-9a-f]+:\s+(.*)", line)
    if not match:
        continue
    if bad.search(match[1].split("//")[0]):
        raise SystemExit(f"Forbidden register or unknown instruction: {line}")
    total += 1
if not total:
    raise SystemExit("No disassembly")
print(f"PASS: {total} generated instructions, no forbidden registers or unknown encodings")
'
