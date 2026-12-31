#!/usr/bin/env python3
"""Validate matched TRIWIZARD OpenTTD trials and extract their paired times."""
import csv
from collections import Counter
from itertools import permutations
import json
import math
from pathlib import Path
import re
import sys

source, hashes = map(Path, sys.argv[1:])
rows = [json.loads(line) for line in source.read_text().splitlines()]
dlls = {name: digest for digest, name in (line.split() for line in hashes.read_text().splitlines())}
engines = {"native": None, "hex-v2": dlls["candidate.dll"], "hex-reduced": dlls["reduced.dll"]}
if engines["hex-v2"] == engines["hex-reduced"]:
    raise SystemExit("Candidate and reduced DLL hashes are identical")
games = {
    20: "6966b4f7c4df29b9cc018029a0975ca7c475126bfd6cb6c6b21468b7ba16c27b",
    100000: "2195e19eb756b5693f5fabec7e5c719d42e50daff0e7e9342cfd2f03aab02a7e",
}
executables = {
    True: "65a9ca9aeb01d00dbffdc98ff96d19a87652cd3be188a9487b188a13de86c812",
    False: "90c82ddd0136088cd705c95cbe3e249dd9455a5a2fc142693286e23b118e0af7",
}
seen = set()
result = []
seeds = {r["seed"] for r in rows}
if seeds not in ({12345}, {596}):
    raise SystemExit("Expected the original or the balanced comparison")
balanced = seeds == {596}
rounds = 13 if balanced else 5
loaders = {}
manifests = set()
for r in rows:
    if r["diagnostic"]:
        continue
    engine = r["engine"]
    key = engine, r["iteration"]
    hardware = r.get("hardware") or r["device"]
    manifests.add(hardware["manifest"])
    loader = r["probe_sample"].get("load_trace_sha256", "")
    if (key in seen or engine not in engines or r["workload"] != "openttd-gameplay"
            or r["failure"] or r["cache"] != "warm" or r["exec_mode"] != "android-direct"
            or r["baseline"]["iterations"] != rounds or r["baseline"]["ticks"] != 100000
            or (hardware["model"], hardware["soc"], hardware["android"]) != ("Pixel 7 Pro", "GS201", "17")
            or not re.fullmatch("[0-9a-f]{64}", hardware["manifest"])
            or r["exe_sha256"] != executables[engine == "native"]
            or r["fixture_sha256"] != "c93a0071e99559d9f8946bb9cbc8aa6f3a247df2b096c32d979c7322884ac807"
            or r["dll_sha256"] != engines[engine]
            or not re.fullmatch("[0-9a-f]{64}", loader)
            or loader != loaders.setdefault(engine, loader)):
        raise SystemExit(f"Invalid trial {key}")
    seen.add(key)
    short, long = r["samples"]
    for n, sample in zip(games, (short, long)):
        if (sample["failure"] or sample["exit_code"] != 0 or sample["ticks"] != n
                or sample["canonical_sha256"] != games[n]):
            raise SystemExit(f"Save or exit mismatch at {key}, {n} ticks")
        if engine != "native":
            cfg = sample["hex_counters"]
            if (cfg["engine"], cfg["diag_no_barriers"], cfg["profile"], cfg["hot"]) != (2, 0, 0, 0):
                raise SystemExit(f"Unexpected engine configuration at {key}")
    delta = long["wall_s"] - short["wall_s"]
    if delta < 1.5 or not math.isclose(r["ticks_per_s"], 99980 / delta):
        raise SystemExit(f"Invalid paired timing at {key}")
    if engine != "native" and r["iteration"] > 1 and any(
            s["hex_counters"].get("grimoire_hits", 0) <= 0 for s in (short, long)):
        raise SystemExit(f"Missing cache hits in warm trial {key}")
    result.append([engine, r["iteration"], r["position"], short["wall_s"], long["wall_s"],
                   f"{delta:.9f}", f"{99980 / delta:.2f}", short["hex_counters"].get("grimoire_hits"),
                   long["hex_counters"].get("grimoire_hits"), loader])
if len(manifests) != 1 or len(set(loaders.values())) != len(engines):
    raise SystemExit("Expected one deployment and a distinct loader trace for each engine")
if seen != {(e, i) for e in engines for i in range(1, rounds + 1)}:
    raise SystemExit(f"Expected {rounds} complete iterations on all three engines")
orders = []
for i in range(1, rounds + 1):
    order = sorted((r[2], r[0]) for r in result if r[1] == i)
    if [pos for pos, _ in order] != [0, 1, 2]:
        raise SystemExit(f"Invalid engine positions in round {i}")
    orders.append(tuple(name for _, name in order))
if balanced and any(Counter(orders[i:i + 6]) != Counter(permutations(engines)) for i in (1, 7)):
    raise SystemExit("Each six-round block must contain all launch orders")
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["engine", "iteration", "position", "short_s", "long_s", "paired_s", "ticks_per_s",
                 "short_cache_hits", "long_cache_hits", "loader_trace_sha256"])
writer.writerows(result)
