#!/usr/bin/env python3
"""Compare all eight FPATAN bands against the native binary80 stream."""
import argparse
from pathlib import Path
import re


def records(path):
    with path.open() as src:
        for band in range(8):
            for index in range(0, 131072, 64):
                fields = src.readline().split()
                if (len(fields) != 4 or fields[:3] != ["ATAN", str(band), str(index)]
                        or not re.fullmatch("[0-9a-f]{1536}", fields[3])):
                    raise ValueError(f"Invalid {path.name} at band {band}, row {index}")
                for start in range(0, 1536, 24):
                    raw = int(fields[3][start:start + 24], 16)
                    exponent = (raw >> 80) & 0x7fff
                    mantissa = (raw >> 16) & ((1 << 64) - 1)
                    if exponent == 0x7fff or (mantissa >> 63) != bool(exponent):
                        raise ValueError(f"Invalid binary80 result at band {band}, row {index}")
                    rank = (max(1, exponent) - 1) * (1 << 63) + mantissa
                    yield raw >> 95, rank, raw & 0xffff
        if src.read():
            raise ValueError(f"Extra records in {path.name}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--strict", action="store_true", help="require exact agreement")
    args = parser.parse_args()
    native = records(args.directory / "atan-native.txt")
    guest = records(args.directory / "atan-device.txt")
    print("band,vectors,differing_vectors,value_differences,c1_differences,sign_differences,other_status_differences,over_one_step")
    total = 0
    failed = False
    for band in range(8):
        differences = values = c1 = signs = status = outside = 0
        for _ in range(131072):
            a, b = next(native), next(guest)
            differences += a != b
            values += a[:2] != b[:2]
            c1 += bool((a[2] ^ b[2]) & 512)
            signs += a[0] != b[0]
            status += bool((a[2] ^ b[2]) & ~512)
            outside += abs(a[1] - b[1]) > 1
        print(band, 131072, differences, values, c1, signs, status, outside, sep=",")
        total += differences
        failed |= bool(signs or status or outside)
    for stream in (native, guest):
        if next(stream, None) is not None:
            raise ValueError("Extra results")
    if failed or (args.strict and total):
        raise SystemExit(f"{total} FPATAN vectors differed from native")


if __name__ == "__main__":
    main()
