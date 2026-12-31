#!/usr/bin/env python3
"""Check scalar SSE results after MMX transfers, including FTZ cancellation."""
import argparse
import csv
import re
import sys


def adjacent(n):
    """Predict the difference of adjacent magnitudes in least-subnormal units."""
    wide = bool(n & 8192)
    fraction = 52 if wide else 23
    exponent = 1 + ((n & 255) >> 2)
    cross = not n & 1
    daz = (n >> 10) & 1
    ftz = (n >> 11) & 1
    mxcsr = 0x1f84 | ((n >> 8 & 3) << 13) | (daz << 6) | (ftz << 15)
    # Immediately below a power of two the spacing halves, except at
    # the boundary with the subnormals. DAZ can remove that input.
    power = max(0, exponent - 1 - cross)
    if cross and exponent == 1:
        if daz:
            power = fraction
        else:
            mxcsr |= 2
    if power >= fraction:
        bits = (power - fraction + 1) << fraction
    elif ftz:
        bits = 0
        mxcsr |= 0x30
    else:
        bits = 1 << power
    if bool(n & 2) == (n >= 32768):
        bits |= 1 << (63 if wide else 31)
    if not wide:
        bits |= 0x1234567800000000
    return f"{bits:032x} {mxcsr:04x} 1"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native")
    parser.add_argument("translated")
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(("group", "instruction", "records", "result_diff", "mxcsr_diff", "carry_diff"))
    pattern = re.compile(r"TINY ([0-9]+) [0-9a-f]{32} [0-9a-f]{4} [01]")
    failures = 0
    with open(args.native) as native, open(args.translated) as translated:
        for start in range(0, 49152, 4096):
            differences = [0, 0, 0]
            for n in range(start, start + 4096):
                expected = native.readline().rstrip()
                actual = translated.readline().rstrip()
                for row in (expected, actual):
                    match = pattern.fullmatch(row)
                    if not match or match[1] != str(n):
                        raise SystemExit(f"Missing or malformed scalar record {n}")
                if not expected.endswith(" 1"):
                    raise SystemExit(f"Native carry lost at {n}")
                if n >= 16384 and expected != f"TINY {n} {adjacent(n)}":
                    raise SystemExit(f"Native cancellation disagrees with spacing model at {n}")
                for k, (reference, result) in enumerate(zip(expected.split()[2:], actual.split()[2:])):
                    differences[k] += reference != result
            group = ("grid", "adjacent_positive", "adjacent_negative")[start >> 14]
            op = ("ADDSS", "SUBSS", "ADDSD", "SUBSD")[start >> 12 & 3]
            out.writerow((group, op, 4096, *differences))
            failures += sum(differences)
        if native.read(1) or translated.read(1):
            raise SystemExit("Trailing scalar records")
    if failures:
        raise SystemExit(f"{failures} different scalar fields")


if __name__ == "__main__":
    main()
