#!/usr/bin/env python3
"""Check x87 stack images in instruction, condition code, mask, TOP and tag order."""
import argparse
import csv
import sys

OPS = (
    "FLD", "FXCH", "FST", "FSTP", "FFREE", "FFREEP", "FCMOVB", "FCMOVNB",
    "FADD", "FADDP", "FCOM", "FCOMPP", "FXAM", "FXTRACT", "FSINCOS", "FPTAN",
    "FCOMPP tiny", "FUCOMPP tiny", "FCOMPP qNaN", "FUCOMPP qNaN",
    "FCMOVE", "FCMOVNE", "FCMOVU", "FCMOVNU", "FCMOVBE", "FCMOVNBE",
    "FSIN", "FCOS", "FINCSTP", "FDECSTP", "FABS", "FCHS", "FTST", "FNOP",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native")
    parser.add_argument("translated")
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(("instruction", "initial_cc", "records", "pending", "c1_only", "c2_only", "other"))
    errors = 0
    with open(args.native) as native, open(args.translated) as translated:
        for op, name in enumerate(OPS):
            for seed in range(2):
                pending = c1 = c2 = other = 0
                for i in range(4096 * seed, 4096 * (seed + 1)):
                    prefix = f"STACK {op} {i} "
                    images = []
                    for stream in (native, translated):
                        line = stream.readline().removesuffix("\n")
                        data = bytes.fromhex(line[len(prefix):])
                        if len(data) != 85 or line != prefix + data.hex():
                            sys.exit(f"Invalid stack image at {prefix}")
                        images.append(data)
                    expected, actual = images
                    if int.from_bytes(expected[:2], "little") != (0x37c if i & 2048 else 0x37f):
                        sys.exit(f"Invalid control word at {prefix}")
                    pending += bool(expected[2] & 128)
                    if expected == actual:
                        continue
                    if expected[:3] == actual[:3] and expected[4:] == actual[4:]:
                        change = expected[3] ^ actual[3]
                        if change == 2:
                            c1 += 1
                            continue
                        if change == 4:
                            c2 += 1
                            continue
                    other += 1
                out.writerow((name, "4700" if seed else "0000", 4096, pending, c1, c2, other))
                errors += c1 + c2 + other
        if native.read(1) or translated.read(1):
            sys.exit("Trailing stack images")
    if errors:
        sys.exit(f"{errors} differing stack images")


if __name__ == "__main__":
    main()
