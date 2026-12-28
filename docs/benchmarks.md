# HEX and Hangover FEX benchmarks

> **QEMU-hosted results only.** The execution path is x86-64 → HEX/FEX → ARM64 → QEMU → x86-64. Absolute timings include QEMU TCG overhead. We can measure changes in HEX block dispatches, compilations, dispatcher round-trips, emitted bytes, host RSS and speed ratios on this setup. QEMU can affect each engine differently. Native Snapdragon ARM64 testing is still required.

## Stage 2 baseline

Measured on 28 December 2026 on a Ryzen 9 3900X under Linux with QEMU user mode 10.0.13, Hangover 12.0-rc3 and LLVM-MinGW Clang 23.1.8. The Stage 2 DLL came from `827b9ec` (`stage2-openttd-poc`). The tables show the **median [minimum–maximum]** of three validated processes per engine and workload. Ratios divide the HEX median by the FEX median for the same time metric.

### Win64 microbench.exe

| Engine | Wall time (s) | Guest time (ms) | Peak RSS (MiB) |
|---|---:|---:|---:|
| HEX | 5.186093 [5.000578–5.222505] | 4,946.0537 [4,761.8589–4,979.6857] | 43.082 [43.082–43.082] |
| FEX (default) | 0.459221 [0.458302–0.464087] | 116.9494 [116.9182–118.7450] | 55.500 [55.477–58.246] |

HEX took **11.293×** as long end to end and **42.292×** as long inside the guest timer. The time outside the guest timer includes Wine and emulator startup.

All six processes produced `56f5426b3e76adb9`. The timer brackets 2,097,152 branch-dependent integer iterations, 1,048,576 indirect calls and 1,048,576 scalar and packed SSE2 iterations. The two dispatch targets depend on the previous result. Binary fractions keep the floating-point sums exact. The checksum combines the integer state, both lanes and the scalar sum. A bad checksum or timer fails the run.

### OpenTTD 16.0 Win64, 100 ticks

| Engine | Wall time (s) | Ticks/s | Peak RSS (MiB) |
|---|---:|---:|---:|
| HEX | 114.099859 [113.910828–115.500494] | 0.876425 [0.865797–0.877880] | 260.637 [255.480–261.797] |
| FEX (TSO disabled) | 10.318685 [10.235747–10.318947] | 9.691157 [9.690911–9.769683] | 300.773 [297.105–301.734] |

HEX took **11.058×** as long end to end. Default FEX hit an unhandled read page fault (exit 5) on both a fresh prefix and a warmed prefix. The three successful OpenTTD samples used `FEX_TSOENABLED=0`. This changes the memory-ordering setting. The harness applies it automatically only to FEX running OpenTTD under QEMU and excludes failed probes from the results.

All six saves had seed 12345 in the game log, two towns, ten industries and 100 elapsed ticks. The raw tick counter read 1,380. The decompressed saves matched byte for byte after excluding the 32-character game ID.

### HEX process counters

| Counter | Microbenchmark | OpenTTD |
|---|---:|---:|
| `blocks` | 7,341,313 | 148,804,715 [148,804,682–148,804,952] |
| `instructions` | 36,469,861 | 812,169,683 [812,169,203–812,169,738] |
| `ec_calls` | 30 | 925,583 |
| `compiled` | 151 | 70,183 [70,163–70,212] |
| `code_bytes` | 34,460 | 20,211,024 [20,205,816–20,218,508] |
| `threads` | 1 | 6 |

A single value means all three runs agreed.

The HEX summary reports completed block dispatches, guest instructions, EC entry calls, generated blocks including recompiles, code bytes excluding alignment, and thread initialisations. EC calls exclude continuations. Use the dispatch count to track returns to the dispatcher as chaining changes. The black-box FEX run provides no equivalent HEX counters.

## Reproduce

Use a checkout containing the harness. On x86-64, follow [the Stage 2 setup](openttd-stage2.md) for the toolchain, OpenTTD, OpenGFX 8.0 and Xvfb. The harness uses the existing `target/hex-dll/hex.dll` and never builds it. To repeat the original run after changing HEX, supply the saved Stage 2 DLL or a DLL built separately from the tag. Check the hash before comparing runs.

```bash
cd /home/mike/projects/hex && source scripts/env.sh
mkdir -p .cache/bench
# Once, while target contains the Stage 2 DLL
cp -n target/hex-dll/hex.dll .cache/bench/stage2.dll
echo '227f730d69d6a5e7136abc3d8f9c2f49244a80ceff8cb81f5db68efb5ba3d72a  .cache/bench/stage2.dll' | sha256sum -c - &&
HEX_BENCH_DLL=.cache/bench/stage2.dll scripts/bench.sh --engine both --workload all --runs 3 --label stage2-baseline
```

The local baseline batch was `run.vce8tz14`. These SHA-256 digests identify the other measured binaries.

| Binary | SHA-256 |
|---|---|
| `libarm64ecfex.dll` | `c374dbee9a58cdb4ce9f727b0d7af9269e6043fdb0f7f4e1608a797cd7af7cf0` |
| `microbench.exe` | `fcdf8d2565891f66df6983f98b71911ce5e46c5424958146047ad937637579e2` |
| `openttd.exe` | `90c82ddd0136088cd705c95cbe3e249dd9455a5a2fc142693286e23b118e0af7` |

The benchmark compiles [microbench.c](../crates/hex-rune/tests/microbench.c) with `x86_64-w64-mingw32-clang -O2 -Wl,--no-insert-timestamp`. Each engine uses the same executable. The harness supplies the Windows path to the generated configuration as `$config`. On this host it runs the [Stage 2 world fixture](../scripts/openttd-hex.sh) with these arguments.

```bash
"$HEX_WINE" "$OPENTTD_EXE" -v null:ticks=100 -r 640x480 -s null -m null -b 32bpp-simple -I OpenGFX -c "$config" -x -Q -G 12345 -g
```

The harness creates a fresh directory for each run. The 64×64 map uses sprite fonts and autosave on exit. The game-start script records the generation seed. The [save checker](../scripts/check-openttd-save.py) independently checks the map, towns, industries and calendar and economy clocks. World preparation advances the raw tick counter. The 100 elapsed ticks are measured from 1 January 1950.

- The harness alternates HEX then FEX within each pair, finishing the microbenchmark before OpenTTD. It warms a private Wine prefix with an untimed registry query, selects the emulator with `HODLL64` and verifies the loaded DLL in the Wine log.
- Wall time runs from process launch to exit using a monotonic nanosecond clock. It includes Wine startup, translation, execution and teardown. OpenTTD ticks/s is 100 divided by wall seconds, including world generation and the exit save. The microbenchmark also reports its own `QueryPerformanceCounter` interval.
- Peak RSS comes from Linux `wait4` per invocation in KiB divided by 1,024. This is the largest process high-water mark in the waited process tree. It includes QEMU on this host and excludes the separate persistent Wine server and Xvfb.
- [bench.sh](../scripts/bench.sh) appends each validated sample to `.cache/bench/results.jsonl`. Group by `batch`, `host_mode`, `label`, `engine`, `workload` and `fex_tso`. Each row includes the DLL and executable SHA-256 hashes. The batch directory holds stdout, loader logs, saves and checker output. A failed sample stops the command and leaves prior validated rows intact.

### Other runs

```bash
cd /home/mike/projects/hex && source scripts/env.sh
scripts/bench.sh --label charm-chain --engine hex --workload all --runs 3
scripts/bench.sh --label fex-baseline --engine fex --workload micro
scripts/bench.sh --label fex-default-probe --engine fex --workload openttd --runs 1 --fex-tso default
```

On native ARM64 Linux, install native Hangover with its Win64 FEX DLL, an ARM64-hosted LLVM-MinGW cross-compiler, Xvfb with xauth, Python 3 and GNU coreutils. Stage the same game assets and HEX DLL. The pinned x86-64 host tools are specific to the QEMU setup. The native path uses `wine` from PATH and skips the QEMU wrapper. Set `HEX_NATIVE_WINE` and `HEX_BENCH_CC` to absolute executable paths if needed. Both workloads use default FEX settings on native ARM64 unless explicitly overridden. Keep `native-aarch64` and `qemu-aarch64-on-x86_64` results separate.

## Stage 3

Record the candidate commit and host mode for each row. Compare with the Stage 2 median on the same host using the same workload and FEX settings.

| Candidate | Commit / host mode | Micro guest ms | OpenTTD wall s | OpenTTD ticks/s | OpenTTD dispatches | OpenTTD peak MiB |
|---|---|---:|---:|---:|---:|---:|
| CHARM-1 | Pending | — | — | — | — | — |
| CHARM-2 | Pending | — | — | — | — | — |
| CHARM-3 | Pending | — | — | — | — | — |
| MAGIC | Pending | — | — | — | — | — |
