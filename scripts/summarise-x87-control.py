#!/usr/bin/env python3
"""Check both control-word streams, including the sticky exception schedule."""

import csv
import itertools
from pathlib import Path
import struct
import sys


NAMES = ("add", "multiply", "divide", "root", "sticky", "clean_window", "sticky_window")
RECORD = struct.Struct("<HHB10s10sQ")


def records(path):
    with Path(path).open() as stream:
        for op in range(len(NAMES)):
            for start in range(0, 65536, 16):
                fields = stream.readline().split()
                if len(fields) != 4 or fields[:3] != ["CONTROL", str(op), str(start)]:
                    raise ValueError(f"{path} expected operation {op}, word {start:#06x}")
                block = bytes.fromhex(fields[3])
                if len(block) != RECORD.size * 16:
                    raise ValueError(f"{path} incorrect block size")
                for index, data in enumerate(RECORD.iter_unpack(block), start):
                    yield op, index, data
        if stream.read():
            raise ValueError(f"{path} unexpected trailing data")


def check(op, raw, record):
    cw, sw, tags, first, second, stored = record
    expected = (raw & 0x1f3f) | (0x7f if op >= 5 else 0x40)
    pending = bool(sw & ~cw & 63)
    if cw != expected or (sw & 0x8080) != (0x8080 if pending else 0):
        raise ValueError(f"bad control or summary bits at {op}, {raw:#06x}")
    if op == 4:
        flags = (raw >> 6) & 63
        if (sw & 0x7f7f, tags, first) != (0x3800 | flags, 0x80, struct.pack("<QH", 0xa000000000000001, 0x3fff)):
            raise ValueError(f"sticky flags or register changed at {raw:#06x}")
    if op >= 5 and (tags or sw & 0x3800 or not stored or (op == 6 and not sw & 32)):
        raise ValueError(f"bad window state at {op}, {raw:#06x}")


def main(native, device):
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("operation", "records", "pending", "precision_flag", "differences"))
    pairs = zip(records(native), records(device), strict=True)
    for op, group in itertools.groupby(pairs, key=lambda pair: pair[0][0]):
        pending = precision = count = 0
        for (kind, raw, expected), (other, word, actual) in group:
            check(kind, raw, expected)
            if (kind, raw, expected) != (other, word, actual):
                raise ValueError(f"state mismatch at {kind}, {raw:#06x}")
            count += 1
            pending += bool(expected[1] & 0x80)
            precision += bool(expected[1] & 32)
        writer.writerow((NAMES[op], count, pending, precision, 0))


if __name__ == "__main__":
    main(*sys.argv[1:])
