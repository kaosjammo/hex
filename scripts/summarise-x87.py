#!/usr/bin/env python3
"""Check completeness and result bits before reporting physical timings."""
import argparse
from collections import Counter, defaultdict
import math
from pathlib import Path
import re
from statistics import median

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
parser.add_argument("--rounds", type=int, default=6)
parser.add_argument("--per-launch", action="store_true",
                    help="report separate medians for each pair of focused probe launches")
parser.add_argument("--affinity", action="store_true", help="check the separate CPU affinity run")
parser.add_argument("--focused-only", action="store_true", help="check a longer standalone AB/BA probe run")
parser.add_argument("--variants", action="store_true", help="check alternative x87 expression shapes")
parser.add_argument("--arrays", action="store_true", help="check indexed x87 array reductions")
parser.add_argument("--aliases", action="store_true", help="compare MMX transitions with revision 52")
parser.add_argument("--status", action="store_true", help="check status reads and condition transfers")
parser.add_argument("--scalar-add", action="store_true", help="measure the guard on normal SSE inputs")
parser.add_argument("--conversions", action="store_true", help="compare MMX conversion paths in the same DLL")
parser.add_argument("--callbacks", action="store_true", help="compare handler returns with the context recovery build")
args = parser.parse_args()
path = args.directory
engines = ("reduced", "candidate")
cross = "x87_legacy_fp"
divisions = ("d1000000007", "d4294967297", "d16476488873943399191")
probes = ("norm53", "add64", "inexact53", "tiny64", "round24", "negative53",
          "directed64", "wide53", "fallback64", "opposite64", "truncate53", "subnormal53", "subnormalUp53", "mixed64", *divisions)

if args.variants:
    probes = ("multiply53", "memoryAdd53", "memorySub53", "memoryDiv53",
              "root53", "liveAdd64", "changing53", "switchPC")
    args.focused_only = True
elif args.callbacks:
    if (path / "hashes.txt").read_text().splitlines()[0].split()[0] != (
            "7aa721b4f7d029239dff57553b2cef3b80fc9377acd0362dd1522f3171143769"):
        raise SystemExit("The callback benchmark requires the revision 53 context recovery DLL")
    probes = ("handlerReturn", "restoreContext")
    args.focused_only = True
elif args.aliases:
    if (path / "hashes.txt").read_text().splitlines()[0].split()[0] != (
            "6268726aa10538c62422398c7730a8621ef376167ffa7e836f9f7309e0cfd0f4"):
        raise SystemExit("The transition benchmark requires revision 52 as its comparator")
    probes = ("mmxStream", "mmxRead", "mmxReset")
    args.focused_only = True
elif args.status:
    probes = ("statusAX", "statusMemory", "clearStatus", "compareCarry")
    args.focused_only = True
elif args.scalar_add:
    probes = ("addSingle", "subSingle", "addDouble", "subDouble")
    args.focused_only = True
elif args.conversions:
    hashes = (path / "hashes.txt").read_text().splitlines()
    if hashes[0].split()[0] != hashes[1].split()[0]:
        raise SystemExit("Conversion paths need the same DLL")
    expected_modes = [f"{r} {e} " + ("helper" if e == "reduced" else "hardware")
                      for r in range(1, args.rounds + 1)
                      for e in (engines if r % 2 else reversed(engines))]
    if (path / "modes.txt").read_text().splitlines() != expected_modes:
        raise SystemExit("Unexpected conversion launch order or mode")
    probes = ("roundTrip", "sumSingle", "sumDouble", "truncSingle", "truncDouble")
    args.focused_only = True
elif args.arrays:
    probes = ("sum53", "dot53", "normArray53", "sum64", "dot64", "normArray64")
    args.focused_only = True


def require(valid, reason):
    if not valid:
        raise SystemExit(reason)


def parse(row):
    kind, name, *fields = row.split()
    data = dict(field.split("=") for field in fields)
    ms = float(data.pop("ms"))
    require(ms > 0 and math.isfinite(ms), row)
    if name == cross:
        require(kind == "BENCH" and set(data) == {"crc"}, row)
        return name, 0, ms, data["crc"]
    trial = int(data.pop("trial"))
    require(name in probes and 0 <= trial <= 5, row)
    if name in divisions:
        require(kind == "DIV" and set(data) == {"result"}, row)
    else:
        require(kind == "X87" and set(data) == {"result", "sw"}, row)
    return name, trial, ms, (data["result"], data.get("sw"))


require(args.rounds >= 2, "Need at least two rounds")
loaders = (path / "loaders.txt").read_text()
for engine in engines:
    require(re.search(r"Loaded .*h[0-9a-f]{4}-" + engine[0] + r'\.dll" .*: native', loaders),
            f"Missing loader evidence for {engine}")
# The existing cross workload adds 2^-13 to 1.25 exactly 400000 times.
expected = {cross: f"{round((1.25 + 400000 / 8192) * 10000):016x}"}
native = Counter()
reference = (path / "native.txt").read_text().splitlines()
if args.conversions:
    helper = (path / "helper-native.txt").read_text().splitlines()
    require(reference.pop(0) == "MODE hardware" and helper.pop(0) == "MODE helper", "Unexpected modes")
    require([parse(r)[:2] + parse(r)[3:] for r in reference]
            == [parse(r)[:2] + parse(r)[3:] for r in helper], "Native conversion modes disagree")
for row in reference:
    name, trial, _, result = parse(row)
    require(expected.setdefault(name, result) == result, f"Unstable native result {name}")
    native[name, trial] += 1
require(native == Counter((n, t) for n in probes for t in range(6)), "Incomplete native run")
if args.affinity:
    groups = {(str(cpu), str(r), e) for cpu in (0, 4, 6) for r in (1, 2) for e in engines}
    masks = set()
    for row in (path / "masks.txt").read_text().splitlines():
        cpu, launch, engine, maximum, count, total = row.split()
        key = cpu, launch, engine
        require(key not in masks and int(maximum) > 0 and int(count) > 0 and count == total, row)
        masks.add(key)
    require(masks == groups, "Missing CPU affinity evidence")
    require(len(loaders.splitlines()) == len(groups), "Missing DLL trace")
    seen = Counter()
    samples = defaultdict(list)
    for line in (path / "affinity.txt").read_text().splitlines():
        cpu, launch, engine, row = line.split(maxsplit=3)
        name, trial, ms, result = parse(row)
        require(result == expected[name] or (engine == "reduced" and not args.scalar_add), line)
        seen[cpu, launch, engine, name, trial] += 1
        if trial:
            samples[cpu, name, engine].append(ms)
    require(seen == Counter((*key, n, t) for key in groups for n in probes for t in range(6)),
            "Missing or duplicate affinity samples")
    print("cpu,kernel,n_per_engine,reduced_ms,candidate_ms,reduced_over_candidate")
    for cpu in ("0", "4", "6"):
        for name in probes:
            old, new = (median(samples[cpu, name, e]) for e in engines)
            print(f"{cpu},{name},10,{old:.5f},{new:.5f},{old/new:.3f}")
    raise SystemExit(0)
if args.focused_only:
    require(args.rounds % 2 == 0 and not args.affinity, "Expected balanced AB/BA launches")
    traced = re.findall(r'Loaded .*h[0-9a-f]{4}-([rc])\.dll" .*: native', loaders)
    require(traced == list("rccr") * (args.rounds // 2), "Missing or out-of-order DLL loads")
else:
    native_faults = (path / "pending-native.txt").read_text()
    require(native_faults == (path / "pending-device.txt").read_text(), "Delayed exceptions differ")
    names = """zero invalid stack denormal precision store overflow underflow store-overflow
    store-underflow late-unmask environment denormal-add integer fnop""".split()
    # Published revisions 49 and 50 predate the exact subnormal probes.
    candidate = (path / "hashes.txt").read_text().splitlines()[1].split()[0]
    historical = candidate in {
        "e70f05ca3c01d2b6155224e57f998c10a6b4cda66123acdfb6244f7c9940bd00",
        "107b5dd84879afb0a584ccf54c8b8370397b54697863747130a43f1bc43cdd9e",
    }
    if not historical:
        names += ["sqrt-negative", "sqrt-sticky", "exact-float", "exact-double"]
    # Revisions 51 and 52 predate the delayed MMX probes.
    mmx_cases = not historical and candidate not in {
        "468376429b2841266880d21e3af28fe2bdf47e0c1802e982f86cdbfb48dcb364",
        "6268726aa10538c62422398c7730a8621ef376167ffa7e836f9f7309e0cfd0f4",
    }
    if mmx_cases:
        names += ["mmx-read", "mmx-add", "mmx-memory", "emms"]
    # Archived builds through the original revision 61 predate the range probes.
    range_cases = mmx_cases and candidate not in {
        "bfcc513e8c3e29927e3245aba186001311b981c05f94e0c181562ddd12d97b80",
        "7aa721b4f7d029239dff57553b2cef3b80fc9377acd0362dd1522f3171143769",
        "0a5442d7e37970d8fdf2d205a40099e5d1bf65edb02cdce8933b835109d5a8c5",
        "fbd38c13e44bb603aa74a1ee4db6781cdbbc66d8548824d34d8ecf5da06418dc",
        "e97487c6d710d9c980d87e31374074042b54f5b7181c3fd9e4aa1d6bd47bb82d",
        "558bd98399be5cae01bc5628e7af6d46787fb4a8d934f7d3dfe7fe7cb0fa0ebb",
        "b8ce62e7b77d5a5537b984c31bf0f4b93d2a8d980e60704a53766ab79d4a7b53",
    }
    if range_cases:
        names += ["remainder", "nearest", "scale-high", "scale-low"]
    require([line.split()[0] for line in native_faults.splitlines()] == names, "Missing exception cases")
    require(all(re.fullmatch(r"op=[0-7][0-9a-f]{2}", row.split()[-1])
                for row in native_faults.splitlines()), "Missing instruction metadata")
    require((path / "faults.txt").read_text().splitlines() == [f"pending {len(names)}", "fault 12"], "Fault count")
    codes = re.findall(r"^(pending|fault) .*exception=0x([a-f0-9]+) ",
                       (path / "exceptions.txt").read_text(), re.MULTILINE)
    expected_codes = [("pending", "c00000" + c) for c in
                      "8e 90 92 8d 8f 8f 91 93 91 93 8f 8f 8d 8f 90".split()]
    if not historical:
        expected_codes += [("pending", "c00000" + c) for c in ("90", "90", "93", "93")]
    if mmx_cases:
        expected_codes += [("pending", "c0000090")] * 4
    if range_cases:
        expected_codes += [("pending", "c00000" + c) for c in ("93", "93", "91", "93")]
    expected_codes += [("fault", "c00000" + c) for c in "05 05 05 8d 05 05 05 05 8f 05 05 05".split()]
    require(codes == expected_codes, "Unexpected Windows exception sequence")
seen = Counter()
mismatch = set()
samples = defaultdict(list)
per_launch = defaultdict(list)
for line in (path / "samples.txt").read_text().splitlines():
    launch, engine, row = line.split(maxsplit=2)
    launch = int(launch)
    name, trial, ms, result = parse(row)
    seen[engine, name, launch, trial] += 1
    if result != expected[name]:
        require(not (args.aliases or args.callbacks or args.conversions or args.scalar_add) and engine == "reduced" and name != cross, f"{line} expected {expected[name]}")
        mismatch.add(name)
    if (name == cross and launch > 0) or trial > 0:
        samples[engine, name].append(ms)
        per_launch[engine, name, launch].append(ms)
launches = range(1, args.rounds + 1) if args.focused_only else (1, 2)
required = Counter()
if not args.focused_only:
    required.update((e, cross, r, 0) for e in engines for r in range(args.rounds + 1))
required.update((e, n, r, t) for e in engines for n in probes for r in launches for t in range(6))
require(seen == required, f"Unexpected {seen-required}, missing {required-seen}")
baseline = "helper" if args.conversions else "context" if args.callbacks else "rev52" if args.aliases else "reduced"
if args.per_launch:
    print(f"kernel,launch,n_per_engine,{baseline}_ms,candidate_ms,{baseline}_over_candidate")
    for name in probes:
        for launch in launches:
            old, new = (median(per_launch[e, name, launch]) for e in engines)
            print(f"{name},{launch},5,{old:.5f},{new:.5f},{old/new:.3f}")
    raise SystemExit(0)
print(f"kernel,n_per_engine,{baseline}_ms,candidate_ms,{baseline}_over_candidate,{baseline}_matches_native")
for name in (probes if args.focused_only else (cross, *probes)):
    old, new = (median(samples[e, name]) for e in engines)
    reference = "checksum" if name == cross else ("no" if name in mismatch else "yes")
    print(f"{name},{len(samples['candidate', name])},{old:.5f},{new:.5f},{old/new:.3f},{reference}")
