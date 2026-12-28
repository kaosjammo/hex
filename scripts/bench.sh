#!/usr/bin/env bash
# Compare an existing HEX DLL with Hangover's Win64 emulator. Never rebuild HEX.
set -euo pipefail
source "$(dirname "$0")/env.sh"
cd "$HEX_ROOT"
ulimit -c 0
unset WAYLAND_DISPLAY HODLL64 FEX_TSOENABLED WINELOADER WINESERVER WINELOADERNOEXEC
case $(uname -m) in
    x86_64)
        mode=qemu-aarch64-on-x86_64
        host="$HEX_ROOT/.cache/stage2/amd64/usr"
        export PATH="$host/bin:$PATH"
        export LD_LIBRARY_PATH="$host/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
        export QEMU_SET_ENV="LD_LIBRARY_PATH=$HEX_ROOT/.cache/stage2/arm64/usr/lib/aarch64-linux-gnu"
        wine="$HEX_WINE"
        reg="$ARM64_SYSROOT/usr/lib/wine/aarch64-windows/reg.exe"
        ;;
    aarch64|arm64)
        mode=native-aarch64
        wine="${HEX_NATIVE_WINE:-wine}"
        reg=reg.exe
        ;;
    *) echo "Expected Linux x86-64 or AArch64" >&2; exit 2 ;;
esac
display=()
if command -v xvfb-run >/dev/null; then
    display=(xvfb-run -a -s '-screen 0 1280x960x24 -noreset')
else
    unset DISPLAY
fi

exec "${display[@]}" python3 - "$mode" "$wine" "$reg" "$@" <<'PY'
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess as sp
import sys
import tempfile
import time

mode, wine, reg = sys.argv[1:4]
parser = argparse.ArgumentParser(prog="scripts/bench.sh")
parser.add_argument("--label", default="baseline")
parser.add_argument("--runs", type=int, default=3)
parser.add_argument("--engine", choices=["hex", "fex", "both"], default="both")
parser.add_argument("--workload", choices=["micro", "openttd", "all"], default="all")
parser.add_argument("--fex-tso", choices=["auto", "default", "0"], default="auto",
                    help="auto disables TSO only for OpenTTD under QEMU")
args = parser.parse_args(sys.argv[4:])
if args.runs < 1:
    parser.error("--runs must be positive")
engines = ["hex", "fex"] if args.engine == "both" else [args.engine]
workloads = ["micro", "openttd"] if args.workload == "all" else [args.workload]
root = Path.cwd()
cache = root / ".cache/bench"
cache.mkdir(parents=True, exist_ok=True)
lock = (cache / "lock").open("a")
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit("Another benchmark is using the prefix")
batch = Path(tempfile.mkdtemp(prefix="run.", dir=cache))
print(f"{mode}, logs in {batch}", file=sys.stderr)
exe = {"micro": cache / "microbench.exe", "openttd": Path(os.environ["OPENTTD_EXE"])}
if "openttd" in workloads:
    if not os.environ.get("DISPLAY") or not exe["openttd"].is_file():
        sys.exit("OpenTTD needs xvfb-run and the Stage 2 game assets")
if "micro" in workloads:
    cc = os.getenv("HEX_BENCH_CC", "x86_64-w64-mingw32-clang")
    sp.run([cc, "-O2", "-Wl,--no-insert-timestamp", "crates/hex-rune/tests/microbench.c",
            "-o", exe["micro"]], check=True)

prefix = cache / ("wine-" + mode)
system = prefix / "drive_c/windows/system32"
env = dict(os.environ, HEX_WINEPREFIX=str(prefix), WINEPREFIX=str(prefix),
           WINEDLLOVERRIDES="mshtml,mscoree=", WINEDEBUG="-all")
# Initialise the private prefix outside the timed region. HODLL64 selects
# the implementation per process, so no registry switch is needed.
def warm(out):
    with (out / "reg.log").open("wb") as log:
        sp.run(["timeout", "-k", "5", "180", wine, reg, "query", r"HKLM\Software"],
               env=env, cwd=out, check=True, stdout=log, stderr=sp.STDOUT)

warm(batch)
dll = {"hex": "hex.dll", "fex": "libarm64ecfex.dll"}
if "hex" in engines:
    source = Path(os.getenv("HEX_BENCH_DLL", "target/hex-dll/hex.dll"))
    shutil.copy(source, batch / "hex.dll")
    (batch / "hex.dll").replace(system / "hex.dll")

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

dll_hash = {e: digest(system / dll[e]) for e in engines}
exe_hash = {w: digest(exe[w]) for w in workloads}
counters = "blocks instructions ec_calls compiled code_bytes threads".split()

def world(out):
    config = out / "world.cfg"
    config.write_text("""[game_creation]
map_x = 6
map_y = 6
[gui]
autosave_on_exit = true
[misc]
prefer_sprite_font = true
""")
    (out / "scripts").mkdir()
    (out / "scripts/game_start.scr").write_text("script game.log\ngetdate\ngetseed\nscript\n")
    return ["-v", "null:ticks=100", "-r", "640x480", "-s", "null", "-m", "null",
            "-b", "32bpp-simple", "-I", "OpenGFX", "-c", "Z:" + str(config).replace("/", "\\"),
            "-x", "-Q", "-G", "12345", "-g"]

def sample(work, engine, index):
    out = batch / f"{work}-{engine}-{index}"
    out.mkdir()
    print(f"{work} {engine} {index}/{args.runs}", file=sys.stderr)
    warm(out)
    child = dict(env, HODLL64=dll[engine], WINEDEBUG="+loaddll")
    tso = None
    if engine == "fex":
        tso = args.fex_tso
        if tso == "auto":
            tso = "0" if mode.startswith("qemu") and work == "openttd" else "default"
        if tso == "0":
            child["FEX_TSOENABLED"] = tso
    cmd = ["timeout", "-k", "5", "600", wine, exe[work]]
    if work == "openttd":
        cmd.extend(world(out))
    with (out / "stdout").open("wb") as stdout, (out / "stderr").open("wb") as stderr:
        start = time.perf_counter_ns()
        with sp.Popen(cmd, env=child, cwd=out, stdout=stdout, stderr=stderr) as proc:
            # Linux wait4 reports rusage for just this child and its waited
            # descendants. RUSAGE_CHILDREN would retain earlier peaks.
            _, status, usage = os.wait4(proc.pid, 0)
            elapsed = (time.perf_counter_ns() - start) / 1e9
            proc.returncode = os.waitstatus_to_exitcode(status)
    if proc.returncode:
        sys.exit(f"Exit {proc.returncode}, see {out}/stderr")
    log = (out / "stderr").read_text(errors="replace")
    loaded = re.findall(r'Loaded .*?\\(hex|[^"\\]*fex)\.dll" at ', log, re.I)
    if {name.lower() + ".dll" for name in loaded} != {dll[engine]}:
        sys.exit(f"Unexpected emulator {loaded} in {out}/stderr")
    row = dict(label=args.label, host_mode=mode, batch=batch.name, run=index,
               engine=engine, workload=work, dll_sha256=dll_hash[engine],
               exe_sha256=exe_hash[work], fex_tso=tso, wall_s=elapsed,
               peak_rss_mib=usage.ru_maxrss / 1024)
    if engine == "hex":
        summaries = re.findall(r"\[HEX\] (blocks=.*)", log)
        if len(summaries) != 1 or re.search(r"starting FEX|\[HEX\] (fault|unimplemented|panic)", log, re.I):
            sys.exit(f"Invalid HEX run in {out}/stderr")
        fields = dict(re.findall(r"(\w+)=(\d+)", summaries[0]))
        row.update({key: int(fields[key]) for key in counters})
    elif "[HEX]" in log:
        sys.exit(f"Unexpected HEX output in {out}/stderr")
    if work == "micro":
        result = re.fullmatch(r"checksum=(56f5426b3e76adb9) elapsed_ms=(\d+\.\d+)\s*",
                              (out / "stdout").read_text())
        if not result or float(result[2]) <= 0:
            sys.exit(f"Invalid microbenchmark output in {out}/stdout")
        row.update(checksum=result[1], guest_ms=float(result[2]))
    else:
        if "Generation Seed: 12345" not in (out / "game.log").read_text().splitlines():
            sys.exit(f"Invalid seed in {out}/game.log")
        with (out / "check.log").open("w") as log:
            sp.run([sys.executable, "-I", root / "scripts/check-openttd-save.py",
                    out / "save/autosave/exit.sav"], check=True, stdout=log)
        row.update(seed=12345, ticks=100, ticks_per_s=100 / elapsed)
    with (cache / "results.jsonl").open("a") as stream:
        print(json.dumps(row), file=stream)
    return row

rows = {(w, e): [] for w in workloads for e in engines}
for work in workloads:
    for index in range(1, args.runs + 1):
        for engine in engines:
            rows[work, engine].append(sample(work, engine, index))

def stats(samples, key):
    if key not in samples[0]:
        return "—"
    values = [row[key] for row in samples]
    if key in counters:
        if min(values) == max(values):
            return f"{values[0]:,}"
        return f"{median(values):,} [{min(values):,}–{max(values):,}]"
    digits = 6 if key in ("wall_s", "guest_ms") else 3
    return (f"{median(values):.{digits}f} "
            f"[{min(values):.{digits}f}–{max(values):.{digits}f}]")

print(f"\n{args.label} · {mode} · n={args.runs} · median [min–max]\n")
print("| Workload | Engine | FEX TSO | Wall s | Guest ms | Ticks/s | Peak RSS MiB |")
print("|---|---|---|---:|---:|---:|---:|")
for (work, engine), samples in rows.items():
    values = [stats(samples, k) for k in ("wall_s", "guest_ms", "ticks_per_s", "peak_rss_mib")]
    print("|", work, "|", engine.upper(), "|", samples[0]["fex_tso"] or "—", "|",
          " | ".join(values), "|")
if args.engine == "both":
    print()
    for work in workloads:
        times = {e: median(row["wall_s"] for row in rows[work, e]) for e in engines}
        print(f"- {work} wall time (HEX / FEX) {times['hex'] / times['fex']:.3f}×")
if "hex" in engines:
    print("\n| HEX workload |", " | ".join(counters), "|")
    print("|---|" + "---:|" * len(counters))
    for work in workloads:
        print("|", work, "|", " | ".join(stats(rows[work, "hex"], k) for k in counters), "|")
PY
