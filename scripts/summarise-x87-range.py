#!/usr/bin/env python3
"""Compare full x87 range-test records before a pending fault is delivered."""
import argparse
import csv
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("native")
parser.add_argument("translated")
args = parser.parse_args()
out = csv.writer(sys.stdout, lineterminator="\n")
out.writerow(("instruction", "records", "pending", "differences", "status", "tags", "registers"))


def block(stream, op, base):
    fields = stream.readline().split()
    if (len(fields) != 4 or fields[:3] != ["RANGE", str(op), str(base)]
            or len(fields[3]) != 16 * 70):
        raise SystemExit(f"Invalid block {op}/{base} in {stream.name}")
    return bytes.fromhex(fields[3])


failures = 0
with open(args.native) as native, open(args.translated) as translated:
    for op, name in enumerate(("FPREM", "FPREM1", "FSCALE", "FXTRACT")):
        pending = different = status = tags = registers = 0
        for base in range(0, 196608, 16):
            mode = base >> 8
            cw = 0x40 | (mode & 63) | ((mode >> 6 & 3) << 10) | ((0, 2, 3)[mode >> 8] << 8)
            control = cw.to_bytes(2, "little")
            expected = block(native, op, base)
            actual = block(translated, op, base)
            for i in range(16):
                a = expected[35*i:35*(i+1)]
                b = actual[35*i:35*(i+1)]
                if a[:2] != control or b[:2] != control:
                    raise SystemExit(f"Unexpected control word at {name}/{base+i}")
                if bool(a[2] & 128) != bool(a[2] & ~cw & 63):
                    raise SystemExit(f"Unexpected native pending state at {name}/{base+i}")
                pending += bool(a[2] & 128)
                if a != b:
                    different += 1
                    status += a[2:4] != b[2:4]
                    tags += a[4] != b[4]
                    registers += a[5:] != b[5:]
        out.writerow((name, 196608, pending, different, status, tags, registers))
        failures += different
    if native.read(1) or translated.read(1):
        raise SystemExit("Trailing range records")
if failures:
    raise SystemExit(f"{failures} different range records")
