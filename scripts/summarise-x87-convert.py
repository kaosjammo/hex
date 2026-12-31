#!/usr/bin/env python3
"""Compare captured MMX conversion results, including pre-resume state."""
import argparse
from collections import Counter
import csv
from pathlib import Path
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("native", type=Path)
parser.add_argument("translated", type=Path)
args = parser.parse_args()
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(("instruction", "source", "records", "pending", "invalid", "inexact",
                 "access", "fault_diff", "x87_diff", "xmm_diff", "mxcsr_diff"))
number = failures = 0
totals = Counter()
with args.native.open() as native, args.translated.open() as translated:
    for op in range(12):
        name = ("CVTPI2PS", "CVTPI2PD", "CVTPS2PI", "CVTTPS2PI", "CVTPD2PI", "CVTTPD2PI")[op // 2]
        counts = Counter()
        diffs = [0] * 4
        for row in range(16384 + 7 * 32):
            mode = 0 if row < 16384 else 1 + (row - 16384) // 32
            index = row if not mode else (row & 31) | (8 << 5) | ((row & 15) << 10)
            fields = ["CONVERT", str(number), str(op), str(mode), str(index)]
            def read(stream):
                data = stream.readline().split()
                if (len(data) != 8 or data[:5] != fields or data[5] not in ("0", "1", "2", "3", "4")
                        or len(data[6]) != 10 or len(data[7]) != 212):
                    raise SystemExit(f"Malformed record {number} in {stream.name}")
                image = bytes.fromhex(data[7])
                return (int(data[5]), bytes.fromhex(data[6])), image[:86], image[86:102], image[102:]
            want = read(native)
            got = read(translated)
            reason = want[0][0]
            if mode == 0 and reason:
                raise SystemExit(f"Unexpected masked exception at {number}")
            if mode >= 4:
                pending = mode in (4, 7) and op not in (1, 3)
                access = (mode >= 6 and op % 2) or (mode == 5 and op in (9, 11))
                if reason != (1 if pending else 4 if access else 0):
                    raise SystemExit(f"Unexpected native fault priority at {number}")
            counts[reason] += 1
            for i in range(4):
                diffs[i] += want[i] != got[i]
            number += 1
        totals.update(counts)
        failures += sum(diffs)
        writer.writerow((name, "memory" if op % 2 else "register", sum(counts.values()),
                         *(counts[i] for i in range(1, 5)), *diffs))
    if native.read(1) or translated.read(1):
        raise SystemExit("Trailing conversion results")
if [totals[i] for i in range(1, 5)] != [640, 152, 492, 320]:
    raise SystemExit("Unexpected native fault counts")
if failures:
    raise SystemExit("MMX conversion differences")
