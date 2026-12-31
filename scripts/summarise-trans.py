#!/usr/bin/env python3
"""Compare binary80 pairs and status before reporting guest timings."""
import argparse
import math
from pathlib import Path
import re
from statistics import median

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
parser.add_argument("--strict", action="store_true", help="require exact results and status")
args = parser.parse_args()
path = args.directory
ops = ("fsin", "fcos", "fsincos", "fptan", "f2xm1", "fpatan", "fyl2x", "fyl2xp1")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def indices(op):
    return [i for i in range(326) if op not in ("f2xm1", "fyl2xp1") or not 64 <= i < 128]


def read(name):
    data = {}
    for row in (path / name).read_text().splitlines():
        tag, op, index, cw, x, y, sw, a, b, count, ms = row.split()
        index, count, ms = int(index), int(count), float(ms)
        require(tag == "TRANS" and (op, index) not in data, row)
        require(count == (1 if index < 320 else 100000), row)
        require(math.isfinite(ms) and (ms >= 0 if count == 1 else ms > 0), row)
        for value in (a, b, x, y):
            require(re.fullmatch("[0-9a-f]{20}", value), row)
        for value in (sw, cw):
            require(re.fullmatch("[0-9a-f]{4}", value), row)
        data[op, index] = (cw, (x, y), int(sw, 16), int(a, 16), int(b, 16), ms)
    require(set(data) == {(op, i) for op in ops for i in indices(op)}, f"Incomplete {name}")
    return data


def rank(v):
    e, m = (v >> 64) & 0x7fff, v & ((1 << 64) - 1)
    require(e < 0x7fff and (m >> 63) == (e != 0), f"Invalid result {v:020x}")
    return (max(e - 1, 0) << 63) + m


native, guest = read("trans-native.txt"), read("trans-device.txt")
print("instruction,vectors,differing_vectors,value_differences,c1_differences,other_status_differences,max_steps,guest_ms_per_100000")
fail = False
total = 0
for op in ops:
    differences = values = c1 = status = maximum = 0
    for i in indices(op):
        a, b = native[op, i], guest[op, i]
        require(a[:2] == b[:2], f"Input mismatch {op} {i}")
        if i >= 320:
            require(a[:-1] == b[:-1] == native[op, 320][:-1], f"Timing result mismatch {op} {i}")
            continue
        for x, y in zip(a[3:5], b[3:5]):
            require((x ^ y) >> 79 == 0, f"Sign mismatch {op} {i}")
            maximum = max(maximum, abs(rank(x) - rank(y)))
        differences += a[2:5] != b[2:5]
        values += a[3:5] != b[3:5]
        c1 += bool((a[2] ^ b[2]) & 512)
        status += bool((a[2] ^ b[2]) & ~512)
    if op in ("f2xm1", "fptan", "fsin", "fcos", "fsincos", "fpatan"):
        require(differences == 0, f"{differences} {op} vectors differed from native")
    total += differences
    elapsed = median(guest[op, i][-1] for i in range(321, 326))
    print(f"{op},{len(indices(op))-6},{differences},{values},{c1},{status},{maximum},{elapsed:.5f}")
    fail |= maximum > 1 or status != 0
require(not fail, "Error exceeded one step or status differed outside C1")
require(not args.strict or total == 0, f"{total} vectors differed from native")
