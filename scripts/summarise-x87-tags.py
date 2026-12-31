#!/usr/bin/env python3
"""Check every legacy tag input and count differences against native x86."""
import argparse
import csv
from pathlib import Path
from struct import pack
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("native", type=Path)
parser.add_argument("translated", type=Path)
parser.add_argument("--strict", action="store_true")
args = parser.parse_args()

# Classes in the seed's logical order, independent of either emulator.
# Signed zeros are zero, finite normals valid. The subnormal, pseudo-denormal,
# NaN and unnormal are special. FLDENV keeps the seed's physical slots.
classes = (1, 0, 2, 2, 2, 2, 1, 0)
slots = ((0, 0), (1 << 63, 0x3fff), (1, 0x8000), (1 << 63, 0),
         (2**64 - 1, 0xffff), (77, 0x4000), (0, 0x8000), (0xabcdef0123456789, 0x8002))
# A saved tag of 11 means empty. The other three have identical meaning.
holes = [sum(3 << n for n in range(0, 16, 2) if (word >> n) & 3 == 3)
         for word in range(65536)]


def read(stream, kind, top, base):
    fields = stream.readline().split()
    if (fields[:4] != ["TAGS", str(kind), str(top), str(base)] or len(fields) != 5
            or len(fields[4]) != 1240):
        raise SystemExit(f"Malformed or missing {stream.name} row at {kind}, {top}, {base}")
    return bytes.fromhex(fields[4])


writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["restore", "environment_bytes", "top", "images", "tag_differences",
                 "other_image_differences"])
total = 0
with args.native.open() as native, args.translated.open() as translated:
    for kind in range(4):
        for top in range(8):
            physical = top if kind < 2 else 5
            canonical = sum(c << (2 * ((j + physical) % 8)) for j, c in enumerate(classes))
            meta = (0x5678, 0x1234, 0, 0xabcd, 0x4321) if kind & 1 else (
                0x13575678, 0x1234, 0x6ef, 0x2468abcd, 0x4321)
            header = pack("<6HIHHIHH", 0x7f | top << 8, 0xffff, 0x473d | top << 11,
                          0xffff, canonical, 0xffff, *meta, 0xffff)
            payload = b"".join(pack("<QH", *slots[(j + top - physical) % 8]) for j in range(8))
            tags = other = 0
            control = None
            for base in range(0, 65536, 256):
                x = read(native, kind, top, base)
                y = read(translated, kind, top, base)
                expected = b"".join(pack(">H", canonical | h) for h in holes[base:base+256])
                if x != header + payload + expected:
                    raise SystemExit(f"Native reference differs from model at {kind}, {top}, {base}")
                if x[:8] + x[10:108] != y[:8] + y[10:108]:
                    other += 256
                # The control image always corresponds to input tag zero.
                if base == 0:
                    control = y[108:110][::-1]
                if y[8:10] != control:
                    raise SystemExit("Inconsistent translated control image")
                tags += sum(x[i:i+2] != y[i:i+2] for i in range(108, 620, 2))
            writer.writerow(["FRSTOR" if kind < 2 else "FLDENV", 14 if kind & 1 else 28,
                             top, 65536, tags, other])
            total += tags + other
    if native.read() or translated.read():
        raise SystemExit("Unexpected trailing tag data")
if args.strict and total:
    raise SystemExit("Legacy state restore differs from native x86")
