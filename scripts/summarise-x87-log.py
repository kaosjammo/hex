#!/usr/bin/env python3
"""Check all log results and status words. Keep the actual differences."""
import argparse
from pathlib import Path
import re

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
parser.add_argument("--strict", action="store_true")
parser.add_argument("--boundaries", action="store_true")
args = parser.parse_args()
bands, size = (5, 262144) if args.boundaries else (3, 32768)
path = args.directory


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def lines(engine):
    with (path / f"log-{engine}.txt").open() as source:
        for op in ("fyl2x", "fyl2xp1"):
            for band in range(bands):
                for i in range(0, size, 64):
                    line = source.readline().split()
                    require(len(line) == 5 and line[:4] == ["LOG", op, str(band), str(i)]
                            and re.fullmatch("[0-9a-f]{1536}", line[4]),
                            f"Bad {engine} block at {op} {band} {i}")
                    for j in range(64):
                        yield line[4][j * 24:(j + 1) * 24]
        require(not source.read(), f"Extra {engine} records")


def rank(record):
    exp = int(record[:4], 16) & 32767
    mantissa = int(record[4:20], 16)
    require(exp < 32767 and mantissa >> 63 == int(exp != 0), "Invalid encoding")
    return (max(0, exp - 1) << 63) + mantissa


native, device = lines("native"), lines("device")
total = 0
print("instruction,band,vectors,differing_vectors,value_differences,c1_differences,other_status_differences,max_steps")
with (path / "log-differences.csv").open("w") as out:
    print("instruction,band,index,native,native_sw,device,device_sw", file=out)
    for op in ("fyl2x", "fyl2xp1"):
        for band in range(bands):
            count = values = c1 = maximum = 0
            for i in range(size):
                a, b = next(native), next(device)
                delta = abs(rank(a) - rank(b))
                flags = int(a[20:], 16) ^ int(b[20:], 16)
                require(delta <= 1 and flags & ~512 == 0
                        and (int(a[0], 16) ^ int(b[0], 16)) < 8,
                        f"Range, sign or status difference at {op} {band} {i}")
                if a != b:
                    count += 1
                    values += delta != 0
                    c1 += flags != 0
                    maximum = max(maximum, delta)
                    print(f"{op},{band},{i},{a[:20]},{a[20:]},{b[:20]},{b[20:]}", file=out)
            total += count
            print(f"{op},{band},{size},{count},{values},{c1},0,{maximum}")
require(next(native, None) is None and next(device, None) is None, "Extra records")
require(not args.strict or total == 0, f"{total} logarithm vectors differed from native")
