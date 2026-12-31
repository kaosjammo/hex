#!/usr/bin/env python3
"""Verify the full arithmetic exception matrix against a native record stream."""
import csv
from pathlib import Path
import sys


OPS = """FSQRT FSTP32 FSTP64 FST32 FST64 FADD32 FADD64 FSUBR32 FSUBR64
FMUL32 FMUL64 FDIV32 FDIV64 FCOMI FUCOMI FCOMIP FUCOMIP FADDP FMULP FDIVP""".split()
FIELDS = {"status": (2, 4), "tags": (4, 5), "registers": (5, 25),
          "memory": (25, 33), "flags": (33, 35)}


def records(path):
    with Path(path).open() as stream:
        for op in range(len(OPS)):
            for mode in range(768):
                fields = stream.readline().split()
                if (len(fields) != 4 or fields[:3] != ["EXCEPTIONS", str(op), str(mode * 16)]
                        or len(fields[3]) != 16 * 70):
                    raise SystemExit(f"Missing or invalid block in {path} for {OPS[op]} mode {mode}")
                data = bytes.fromhex(fields[3])
                cw = 0x40 | (mode & 63) | ((mode >> 6 & 3) << 10) | ((0, 2, 3)[mode >> 8] << 8)
                for offset in range(0, 16 * 35, 35):
                    row = data[offset:offset + 35]
                    if row[:2] != cw.to_bytes(2, "little"):
                        raise SystemExit(f"Control mismatch in {path} for {OPS[op]} mode {mode}")
                    yield op, row
        if stream.read():
            raise SystemExit(f"Unexpected trailing records in {path}")


if len(sys.argv) != 3:
    raise SystemExit("Expected native stream and comparison stream")
counts = [[0] * (1 + len(FIELDS)) for _ in OPS]
for (op, ref), (_, got) in zip(records(sys.argv[1]), records(sys.argv[2]), strict=True):
    if ref != got:
        counts[op][0] += 1
        for j, (start, end) in enumerate(FIELDS.values(), 1):
            counts[op][j] += ref[start:end] != got[start:end]
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["operation", "records", "differences", *FIELDS])
for op, row in zip(OPS, counts):
    writer.writerow([op, 12288, *row])
if any(row[0] for row in counts):
    raise SystemExit(1)
