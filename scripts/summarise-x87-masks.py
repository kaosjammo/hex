#!/usr/bin/env python3
"""Compare the live x87 state from the native and translated mask probes."""
import argparse
from pathlib import Path
import re


def group(stream, band, count):
    for i in range(0, count, 32):
        row = stream.readline().split()
        if (len(row) != 4 or row[:3] != ["MASK", str(band), str(i)]
                or not re.fullmatch("[a-f0-9]{1600}", row[3])):
            raise ValueError(f"Malformed stream {stream.name} at band {band}, sample {i}")
        data = bytes.fromhex(row[3])
        for j in range(0, len(data), 25):
            yield data[j:j+25]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("translated", type=Path)
    parser.add_argument("--report-only", action="store_true", help="allow historical differences")
    args = parser.parse_args()
    total = 0
    print("band,instruction,vectors,differing_vectors,cw,sw,tags,st0,st1")
    with args.native.open() as native, args.translated.open() as guest:
        for band, name in enumerate(("fpatan", "fyl2x", "fyl2xp1", "negative_cut", "positive_cut")):
            count = 28 * 28 * 256 if band < 3 else 262144
            fields = [0] * 5
            changed = 0
            for i, (x, y) in enumerate(zip(group(native, band, count), group(guest, band, count), strict=True)):
                cw = (0x340 | (((i >> 6) & 3) << 10) | (i & 63) if band < 3
                      else (0x7f, 0x27f, 0x37f)[i // 8 % 3] | ((i & 3) << 10))
                if int.from_bytes(x[:2], "little") != cw or (x[3] >> 3 & 7, x[4]) not in ((6, 0xc0), (7, 0x80)):
                    raise ValueError(f"Unexpected native state at band {band}, sample {i}")
                if x != y:
                    changed += 1
                    for j, (a, b) in enumerate(((0, 2), (2, 4), (4, 5), (5, 15), (15, 25))):
                        fields[j] += x[a:b] != y[a:b]
            total += changed
            print(band, name, count, changed, *fields, sep=",")
        if native.read() or guest.read():
            raise ValueError("Extra records")
    if total and not args.report_only:
        raise SystemExit(f"{total} state records differ")


if __name__ == "__main__":
    main()
