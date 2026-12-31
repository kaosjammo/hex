#!/usr/bin/env python3
"""Compare the x87 comparison instructions, including pre-existing C1."""
import argparse
import csv
import struct
import sys

OPS = ("FCOM", "FCOMP", "FCOMPP", "FUCOM", "FUCOMP", "FUCOMPP", "FCOMI", "FCOMIP",
       "FUCOMI", "FUCOMIP", "FTST", "FCOM m32", "FCOMP m32", "FCOM m64", "FCOMP m64",
       "FICOM m16", "FICOMP m16", "FICOM m32", "FICOMP m32")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native")
    parser.add_argument("translated")
    args = parser.parse_args()
    record = struct.Struct("<HHBH20s")
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(("instruction", "records", "pending", "native_c1", "c1_only", "other"))
    errors = 0
    with open(args.native) as native, open(args.translated) as translated:
        for op, name in enumerate(OPS):
            pending = c1 = changed = other = 0
            for base in range(0, 8192, 16):
                prefix = f"COMPARE {op} {base} "
                blocks = []
                for stream in (native, translated):
                    line = stream.readline().removesuffix("\n")
                    data = bytes.fromhex(line[len(prefix):])
                    if line != prefix + data.hex() or len(data) != 16 * record.size:
                        sys.exit(f"Invalid comparison block at {prefix}")
                    blocks.append(record.iter_unpack(data))
                for j, (expected, actual) in enumerate(zip(*blocks, strict=True)):
                    cw, sw, tw, flags, values = expected
                    if cw != 0x37c | ((base >> 10) & 3) or not sw & 4 or not flags & 0x200:
                        sys.exit(f"Invalid native comparison state at {prefix}+{j}")
                    pending += bool(sw & 128)
                    c1 += bool(sw & 512)
                    if expected != actual:
                        if actual == (cw, sw ^ 512, tw, flags, values):
                            changed += 1
                        else:
                            other += 1
            out.writerow((name, 8192, pending, c1, changed, other))
            errors += changed + other
        if native.read(1) or translated.read(1):
            sys.exit("Trailing comparison records")
    if errors:
        sys.exit(f"{errors} differing comparison records")


if __name__ == "__main__":
    main()
