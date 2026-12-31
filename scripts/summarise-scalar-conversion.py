#!/usr/bin/env python3
"""Check each ARM result against x86 and summarise interleaved trials."""
from collections import defaultdict
import csv
from itertools import product
from pathlib import Path
from statistics import median
import sys

root = Path(sys.argv[1])
cpus = (0, 4, 6)
paths = ("ordinary", "resident", "memory")
percentages = range(0, 101, 10)
with (root / "reference.csv").open() as source:
    reference = {int(pct): (n, value) for pct, n, value in csv.reader(source)}
if set(reference) != set(percentages):
    raise SystemExit("Incomplete x86 reference")

times = defaultdict(dict)
with (root / "samples.csv").open() as source:
    for row in csv.DictReader(source):
        cpu, pct, trial, ns = (int(row[k]) for k in ("cpu", "target_percent", "trial", "ns"))
        key = cpu, pct, row["path"]
        if trial in times[key] or ns <= 0 or reference[pct] != (row["small_inputs"], row["checksum"]):
            raise SystemExit(f"Invalid sample {row}")
        times[key][trial] = ns

if set(times) != set(product(cpus, percentages, paths)) or any(
        set(group) != set(range(13)) for group in times.values()):
    raise SystemExit("Missing or unexpected trial")
print("cpu,target_percent,small_inputs,ordinary_ns,resident_ns,memory_ns,ordinary_over_resident,ordinary_over_memory")
for cpu, pct in product(cpus, percentages):
    base, reg, mem = (median(times[cpu, pct, path][j] for j in range(1, 13)) for path in paths)
    print(f"{cpu},{pct},{reference[pct][0]},{base:.1f},{reg:.1f},{mem:.1f},{base/reg:.3f},{base/mem:.3f}")
