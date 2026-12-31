#!/usr/bin/env python3
"""Recheck a four-suite Pixel capture against the native and Wine results."""

import csv
import hashlib
import itertools
from pathlib import Path
import re
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def hashes(directory):
    result = {}
    for line in (directory / "hashes.txt").read_text().splitlines():
        digest, path = line.split()
        require(path not in result and re.fullmatch("[0-9a-f]{64}", digest), line)
        result[path] = digest
    return result


def read_csv(path):
    with path.open(newline="") as stream:
        return list(csv.DictReader(stream))


def check_file(directory, name, *options):
    script = Path(__file__).with_name("summarise-x87.py")
    check = subprocess.run([sys.executable, script, directory, *options], stdout=subprocess.PIPE)
    require(check.returncode == 0, f"Invalid samples in {directory}")
    require((directory / name).read_bytes() == check.stdout, f"Recomputed {directory / name} differs")
    return read_csv(directory / name)


def check(root):
    binaries = hashes(root)
    require(set(binaries) == {"reduced.dll", "candidate.dll"} and len(set(binaries.values())) == 2,
            "Expected two distinct DLLs")
    suites = {"focused": ("--focused-only", 8), "variants": ("--variants", 4),
              "arrays": ("--arrays", 4), "status": ("--status", 8)}
    replay = read_csv(root / "precision.csv")
    modes = set(itertools.product(suites, "01"))
    require(len(replay) == len(modes) and {(r["suite"], r["trace"]) for r in replay} == modes,
            "Incomplete Wine replay")
    kernels = set()
    ratios = []
    wins = pairs = faster = bad_values = bad_status = 0
    for name, (flag, rounds) in suites.items():
        path = root / name
        files = hashes(path)
        require(binaries.items() <= files.items(), f"Unexpected DLLs in {name}")
        options = [flag, "--rounds", str(rounds)]
        summary = check_file(path, "summary.csv", *options)
        launches = check_file(path, "launches.csv", *options, "--per-launch")
        native = (path / "native.txt").read_bytes()
        digest = hashlib.sha256(re.sub(rb"ms=[^ ]+ ", b"", native)).hexdigest()
        for row in replay:
            if row["suite"] == name:
                require(row["exe_sha256"] == files["precision.exe"] and
                        row["values_sha256"] == digest and int(row["records"]) == len(native.splitlines()),
                        f"Wine replay differs in {name}")
        # The single-suite checker already requires complete stable native
        # results and compares every translated trial, including warm-up.
        expected = {f[1]: f[4:] for f in map(str.split, native.decode().splitlines()) if f[0] == "X87"}
        require(kernels.isdisjoint(expected), "Duplicate kernel across suites")
        kernels.update(expected)
        samples = [line.split() for line in (path / "samples.txt").read_text().splitlines()]
        engines = ("reduced", "candidate")
        order = [(str(i), e) for i in range(1, rounds + 1)
                 for e in (engines if i % 2 else engines[::-1])]
        observed = [k for k, _ in itertools.groupby(samples, key=lambda f: tuple(f[:2]))]
        loads = re.findall(r'-([rc])\.dll" .*: native', (path / "loaders.txt").read_text())
        require(order == observed and loads == [e[0] for _, e in order], f"Launch order differs in {name}")
        reduced = {}
        for f in samples:
            if f[1] == "reduced" and f[2] == "X87":
                require(reduced.setdefault(f[3], f[6:]) == f[6:], f"Unstable reduced output for {f[3]}")
        bad_values += sum(reduced[k][0] != v[0] for k, v in expected.items())
        bad_status += sum(reduced[k][1] != v[1] for k, v in expected.items())
        for row in summary:
            if row["kernel"] in expected:
                ratios.append(float(row["reduced_over_candidate"]))
                faster += float(row["candidate_ms"]) < float(row["reduced_ms"])
        for row in launches:
            if row["kernel"] in expected:
                pairs += 1
                wins += float(row["candidate_ms"]) < float(row["reduced_ms"])
    require(len(kernels) == len(ratios) == 32 and pairs == 200, "Unexpected x87 coverage")
    print("kernels,faster_medians,minimum_ratio,maximum_ratio,faster_pairs,pairs,"
          "reduced_value_differences,reduced_status_differences")
    print(len(kernels), faster, f"{min(ratios):.3f}", f"{max(ratios):.3f}",
          wins, pairs, bad_values, bad_status, sep=",")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Supply the directory with the four suites and precision.csv")
    check(Path(sys.argv[1]))
