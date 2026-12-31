#!/usr/bin/env python3
"""Check register-only scalar sequences against the complete native stream."""
import argparse
import csv
import struct
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native")
    parser.add_argument("translated")
    args = parser.parse_args()
    forms = ("preserved", "cleared", "first-self", "second-self",
             "square", "square-first-self", "square-cleared", "square-second-self")
    record = struct.Struct("<QQIHBQ")
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(("form", "first", "second", "records", "differences"))
    errors = 0
    counts = [[0] * 8 for _ in forms]
    with open(args.native) as native, open(args.translated) as translated:
        for mode in range(16):
            mx = 0x1f84 | ((mode & 3) << 13) | ((mode & 4) << 4) | ((mode & 8) << 12)
            for form in range(len(forms)):
                cleared = form in (1, 6)
                for op in range(8):
                    for base in range(0, 1024, 16):
                        prefix = f"CHAINS {mode} {form} {op} {base} "
                        blocks = []
                        for stream in (native, translated):
                            line = stream.readline().removesuffix("\n")
                            if not line.startswith(prefix) or len(line) != len(prefix) + 32 * record.size:
                                sys.exit(f"Missing or malformed {prefix}")
                            data = bytes.fromhex(line[len(prefix):])
                            if line != prefix + data.hex():
                                sys.exit(f"Invalid encoding at {prefix}")
                            blocks.append(record.iter_unpack(data))
                        for j, (expected, actual) in enumerate(zip(*blocks, strict=True)):
                            lo, hi, csr, status, carry, top = expected
                            if (hi != (0 if cleared else 0xfedcba9876543210)
                                    or (op < 4 and lo >> 32 != (0 if cleared else 0xa5fedcba))
                                    or csr & ~63 != mx & ~63 or csr & mx != mx or status != 0x3800
                                    or carry != 1 or top != 0x4000000000000000):
                                sys.exit(f"Invalid native state at {prefix}+{j}")
                            counts[form][op] += expected != actual
        if native.read(1) or translated.read(1):
            sys.exit("Trailing chain records")
    for form, name in enumerate(forms):
        for op, diff in enumerate(counts[form]):
            suffix = "SD" if op & 4 else "SS"
            first = ("SUB" if op & 2 else "ADD") + suffix
            second = ("SUB" if op & 1 else "ADD") + suffix
            out.writerow((name, first, second, 16384, diff))
            errors += diff
    if errors:
        sys.exit(f"{errors} differing chain records")


if __name__ == "__main__":
    main()
