#!/usr/bin/env python3
"""Check scalar result streams with a live x87 value, including page faults."""
import argparse
import csv
import sys


def sums(stream):
    for mode in range(256):
        registers = {}
        for op in range(8):
            for index in range(192):
                n = mode * 192 + index
                row = stream.readline().split()
                if (len(row) != 9 or row[:3] != ["SUMS", str(op), str(n)]
                        or row[5:] != ["1", f"{0x7f | (mode >> 4) << 8:04x}", "3800", "4000000000000000"]
                        or len(row[3]) != 16 or len(row[4]) != 4):
                    sys.exit(f"Bad native scalar record {op}/{n}")
                bits, flags = int(row[3], 16), int(row[4], 16)
                mx = 0x1f84 | ((mode & 3) << 13) | ((mode & 4) << 4) | ((mode & 8) << 12)
                if flags & ~0x3b != mx or (op & 2 == 0 and bits >> 32):
                    sys.exit(f"Unexpected native control or upper bits {op}/{n}")
                if op < 4:
                    registers[op, index] = (bits, flags)
                elif registers[op - 4, index] != (bits, flags):
                    sys.exit(f"Native memory and register results differ at {op}/{n}")
                yield op % 4, "memory" if op >= 4 else "register", row


def faults(stream):
    for n in range(512):
        row = stream.readline().split()
        if (len(row) != 5 or row[:2] != ["SUMFAULT", str(n)] or len(row[2]) != 16
                or len(row[3]) != 4 or len(row[4]) != 62):
            sys.exit(f"Bad native fault record {n}")
        # A source fault sees the product. A store fault sees the sum.
        # Both snapshots must contain ST(0) = 1, TOP = 7 and intact XMM1.
        width = 8 if n & 2 else 4
        value = int(row[2], 16) if n & 4 else 1 << (8 * width - 2)
        expected = "7f030038800000000000000080ff3f" + value.to_bytes(16, "little").hex()
        if row[4] != expected:
            sys.exit(f"Unexpected native fault state {n}")
        yield n % 4, "store" if n & 4 else "load", row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", choices=["sums", "sumfault"])
    parser.add_argument("native", type=argparse.FileType("r"))
    parser.add_argument("translated", type=argparse.FileType("r"))
    args = parser.parse_args()
    counts = {}
    records = sums if args.fixture == "sums" else faults
    for op, form, row in records(args.native):
        key = (("ADDSS", "SUBSS", "ADDSD", "SUBSD")[op], form)
        sample = args.translated.readline().split()
        if len(sample) != len(row) or sample[:2] != row[:2]:
            sys.exit(f"Bad translated record for {row[:3]}")
        pair = counts.setdefault(key, [0, 0])
        pair[0] += 1
        pair[1] += sample != row
    if args.native.read(1) or args.translated.read(1):
        sys.exit("Unexpected trailing records")
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("instruction", "form", "records", "differences"))
    for key, pair in counts.items():
        writer.writerow((*key, *pair))
    if any(pair[1] for pair in counts.values()):
        sys.exit("Translated scalar results differ from native")


if __name__ == "__main__":
    main()
