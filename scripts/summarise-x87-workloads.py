#!/usr/bin/env python3
"""Check pinned TRIWIZARD launch order, loader evidence and checksums."""
import argparse
import csv
import math
from pathlib import Path
import re
from statistics import median
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
path = parser.parse_args().directory
checksums = {
    "fp32_scalar_nbody": "ffffffffffff3e34",
    "fp64_scalar_matmul": "cdb6fe973df159f3",
    "x87_legacy_fp": "000000000007a42d",
}
rows = (path / "workloads.txt").read_text().splitlines()
loads = (path / "loaders.txt").read_text().splitlines()
if len(rows) != 72 or len(loads) != len(rows):
    raise SystemExit("Expected 72 launches with a loader trace for each")
samples = {}
for i, (row, trace) in enumerate(zip(rows, loads)):
    cpu, launch, engine, polls, tag, kernel, elapsed, crc = row.split()
    order = ("reduced", "candidate") if i // 6 % 2 == 0 else ("candidate", "reduced")
    expected = ("046"[i // 24], str(i // 6 % 4 + 1), order[i % 2], tuple(checksums)[i // 2 % 3])
    if (cpu, launch, engine, kernel) != expected or tag != "BENCH" or int(polls) < 1:
        raise SystemExit(f"Incorrect order or missing CPU observation at {row}")
    if not re.search(r'Loaded .*h[0-9a-f]{4}-' + engine[0] + r'\.dll" .*: native', trace):
        raise SystemExit(f"Incorrect DLL at {row}")
    ms = float(elapsed.removeprefix("ms="))
    if not elapsed.startswith("ms=") or not math.isfinite(ms) or ms <= 0 or crc != "crc=" + checksums[kernel]:
        raise SystemExit(f"Invalid time or checksum at {row}")
    samples.setdefault((cpu, kernel, engine), []).append(ms)

out = csv.writer(sys.stdout, lineterminator="\n")
out.writerow(("cpu", "kernel", "pairs", "candidate_wins", "reduced_ms", "candidate_ms",
              "reduced_over_candidate", "median_paired_change_percent"))
for cpu in ("0", "4", "6"):
    for kernel in checksums:
        old, new = (samples[cpu, kernel, engine] for engine in ("reduced", "candidate"))
        changes = [100 * (b / a - 1) for a, b in zip(old, new)]
        out.writerow((cpu, kernel, len(old), sum(x < 0 for x in changes),
                      f"{median(old):.4f}", f"{median(new):.4f}",
                      f"{median(old)/median(new):.3f}", f"{median(changes):.2f}"))
