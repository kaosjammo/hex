#!/usr/bin/env python3
"""Check the actual disk header, Wine's CHPE lookup and LLVM disassembly."""
import re
import struct
import subprocess
import sys
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, text=True)


def check(ok, reason):
    if not ok:
        raise SystemExit(f"PE verification failed: {reason}")


dll, *objects = map(Path, sys.argv[1:])
data = dll.read_bytes()


def get(fmt, offset):
    return struct.unpack_from("<" + fmt, data, offset)


# LLVM 23 reports the inferred architecture as Machine for a hybrid image.
# Read the file header itself before using LLVM to inspect the hybrid view.
pe, = get("I", 0x3C)
machine, count = get("HH", pe + 4)
opt = pe + 24
check(data[pe:pe+4] == b"PE\0\0" and machine == 0x8664, "expected disk Machine 0x8664")
check(get("H", opt)[0] == 0x20B and get("H", pe+22)[0] & 0x2000, "expected PE32+ DLL")
base, = get("Q", opt + 24)
sections = opt + get("H", pe + 20)[0]


def offset(rva, size=1, executable=False):
    for i in range(count):
        header = sections + 40*i
        start, length, raw = get("III", header+12)
        if start <= rva and rva + size <= start + length:
            if executable:
                check(get("I", header+36)[0] & 0x20000000, "non-executable RVA")
            return raw + rva - start
    raise SystemExit(f"unmapped RVA {rva:#x}")


config, length = get("II", opt + 112 + 10*8)
check(length >= 0xD0, "short load configuration")
va, = get("Q", offset(config, length) + 0xC8)
meta = get("29I", offset(va-base, 0x74))
version, code_map, ranges, _, redir = meta[:5]
redirects = meta[13]
check(version == 2 and ranges and redirects, "missing CHPE v2 tables")
print("Machine: IMAGE_FILE_MACHINE_AMD64 (0x8664) [on disk], PE32+ DLL")
print(f"CHPEMetadataPointer: {va:#x}, Version: {version}")
native = []
for i in range(ranges):
    tagged, size = get("II", offset(code_map + i*8, 8))
    start = tagged & ~3
    check(size and tagged & 3 in (0, 1, 2), "invalid CodeMap range")
    offset(start, size, True)
    if tagged & 3 == 1:
        native.append((start, start+size))
    print(f"CodeMap: {start:#x}..{start + size:#x} type={tagged & 3}")


def is_ec(rva):
    return rva % 4 == 0 and any(lo <= rva < hi for lo, hi in native)


destinations = {}
for i in range(redirects):
    source, dest = get("II", offset(redir + i*8, 8))
    offset(source, 1, True)
    check(source > max(destinations, default=0) and is_ec(dest), "invalid redirection")
    destinations[source] = dest
print(f"RedirectionMetadata: {redir:#x}, count={redirects}")

report = run("llvm-readobj", "--file-headers", "--coff-load-config",
             "--coff-imports", "--coff-exports", dll)
dll.with_suffix(".readobj.txt").write_text(report.replace(str(dll), "hex.dll"))
imports = re.findall(r"Import \{\s+Name: (\S+)", report)
check([s.lower() for s in imports] == ["ntdll.dll"], f"unexpected imports {imports}")
check(get("II", opt + 112 + 13*8) == (0, 0), "unexpected delay imports")
print("Imports:", *imports)
exports = re.findall(r"Export \{\s+Ordinal: \d+\s+Name: (\S+)\s+RVA: (0x\w+)", report)
expected = set("""ProcessInit ThreadInit ProcessTerm ThreadTerm BTCpu64IsProcessorFeaturePresent
UpdateProcessorInformation BeginSimulation ResetToConsistentState BTCpu64FlushInstructionCache
FlushInstructionCacheHeavy BTCpu64NotifyMemoryDirty BTCpu64NotifyReadFile NotifyMapViewOfSection
NotifyUnmapViewOfSection NotifyMemoryAlloc NotifyMemoryFree NotifyMemoryProtect ExitToX64
RetToEntryThunk DispatchJump""".split())
check(len(exports) == 20 and {n for n, _ in exports} == expected, "wrong export surface")
raw = {"ExitToX64": 0xD2800006, "RetToEntryThunk": 0xD2800026, "DispatchJump": 0xD2800046}
for name, value in exports:
    rva = int(value, 16)
    if name in raw:
        check(is_ec(rva) and get("I", offset(rva, 4, True))[0] == raw[name],
              f"{name} must start with the native source selector")
        dis = run("llvm-objdump", "-d", f"--start-address={base+rva}",
                  f"--stop-address={base+rva+4}", dll)
        print(f"{name} {value} raw:", dis.strip().splitlines()[-1])
    else:
        check(rva in destinations, f"{name} lacks an EC redirect")
        print(f"{name} {value} -> {destinations[rva]:#x}")

headers = run("llvm-readobj", "--file-headers", *objects)
machines = re.findall(r"Machine: .*?\((0x\w+)\)", headers)
check(len(machines) >= len(objects) and all(int(m, 16) == 0xA641 for m in machines),
      "non-ARM64EC input")
# Inspect operands only, excluding addresses, symbol names and comments.
forbidden = re.compile(r"\b(?:[wx](?:13|14|23|24|28)|[vqdshb](?:1[6-9]|2\d|3[01]))\b")
for path in [*objects, dll]:
    dis = run("llvm-objdump", "-d", "--no-show-raw-insn", path)
    for line in dis.splitlines():
        if re.match(r"^\s*[0-9a-f]+:\s", line):
            operands = line.split(":", 1)[1].split("<")[0].split("//")[0]
            check(not forbidden.search(operands), f"{path}: {line}")
print(f"PASS: {len(machines)} ARM64EC COFF objects (0xa641), no forbidden registers, 20 exports")
