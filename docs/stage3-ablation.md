# RUNE Stage 3 ablation

**QEMU-hosted diagnostic · 28 December 2026 · Linux x86-64 · Hangover Wine 12.0-rc3**

The fastest OpenTTD configuration was **combined core plus TRACE at 64 MiB**, taking 33.955 s against 117.607 s in Stage 2. Combined core was fastest on microbench at 3.133 s. CHAIN and IBC each improved both workloads. DEADFLAGS and REGPIN each regressed both workloads in isolation. The lazy pack eliminated most runtime compilations, yet increased median wall time and memory use relative to the otherwise identical 16 MiB configuration.

[TRIWIZARD dashboard](https://github.com/kaosjammo/triwizard/blob/main/reports/stage3-ablation.html) · [Comparisons](https://github.com/kaosjammo/triwizard/blob/main/reports/stage3-compare.txt) · [Raw trials](https://github.com/kaosjammo/triwizard/tree/main/results)

## Measurements

Each row has ten verified microbench checksums and three verified 100-tick simulations. Times are warm-prefix medians in seconds including Wine and game startup. Negative deltas mean less elapsed time. The last three columns are OpenTTD medians. Peak memory is the largest individual process RSS per launch in MiB. Code ratio is the median of per-launch host bytes divided by corresponding guest bytes.

| Configuration | Micro s | vs Stage 2 | OpenTTD s | vs Stage 2 | JIT compiles | Peak MiB | Code ratio |
|---|---:|---:|---:|---:|---:|---:|---:|
| Stage 2 | 7.428 | — | 117.607 | — | 67,970 | 242.5 | — |
| CHAIN | 5.176 | -30.31% | 51.368 | -56.32% | 68,422 | 270.1 | 12.329× |
| IBC | 3.901 | -47.48% | 50.190 | -57.32% | 69,735 | 256.6 | 11.700× |
| DEADFLAGS | 8.096 | +9.00% | 130.294 | +10.79% | 68,193 | 259.7 | 10.739× |
| REGPIN | 8.052 | +8.41% | 133.535 | +13.54% | 67,233 | 263.0 | 12.742× |
| Combined core | 3.133 | -57.82% | 35.701 | -69.64% | 68,252 | 269.4 | 11.201× |
| + TRACE | 3.151 | -57.58% | 33.955 | -71.13% | 43,657 | 264.1 | 10.811× |
| + WARD 16 MiB | 3.179 | -57.20% | 34.692 | -70.50% | 49,304 | 244.6 | 10.915× |
| + MAGIC | 3.845 | -48.24% | 34.966 | -70.27% | 8,586 | 403.5 | 11.697× |

- CHAIN alone reduced OpenTTD dispatcher returns from about 151 million to 26 million. IBC alone still returned about 150 million times and handled most lookups in the thread cache.
- DEADFLAGS emitted fewer bytes per translated byte than the other single-switch rows. It took 10.79% longer than Stage 2 on OpenTTD. REGPIN took 13.54% longer. Both single-switch rows use CHARM, so these deltas include switching from SPELL. The matrix cannot isolate either pass from compiler overhead or establish its marginal contribution within combined core.
- Adding TRACE to core cut OpenTTD time by 4.89%. Microbench moved **+0.56%**, effectively flat with overlapping sample ranges.
- Reducing WARD from 64 to 16 MiB saved 19.5 MiB of median peak RSS. OpenTTD took **2.17% longer** with 5,647 more median JIT compilations. Microbench moved **+0.90%** and never reached the smaller budget.
- Adding MAGIC cut median JIT compilations by **82.59%**. OpenTTD moved **+0.79%**, with overlapping ranges. Peak RSS rose by **158.9 MiB**. A read-only mapping avoids an eager second copy of the 206.8 MiB pack. Its pages still become resident. The micro executable had zero matching blocks and paid the file validation cost, regressing **20.95%** against the previous row.

## What the counters measure

The following OpenTTD counters are independent medians across three launches each. A return is a normal return to the dispatcher. A chain can cover multiple guest blocks before returning. A trace can leave early or iterate internally. The compatibility fields `blocks` and `instructions` therefore cannot establish dynamic guest instruction counts for optimised runs. L1 misses include native destinations. A disabled cache reports zero hits and misses.

| Configuration | Returns | Patched branches | L1 hits | L1 misses | Pack hits | Slabs reclaimed | Maps reclaimed |
|---|---:|---:|---:|---:|---:|---:|---:|
| CHAIN | 26,171,018 | 102,007 | 0 | 0 | 0 | 0 | 0 |
| IBC | 150,468,142 | 0 | 147,681,708 | 3,748,601 | 0 | 0 | 0 |
| DEADFLAGS | 151,214,369 | 0 | 0 | 0 | 0 | 0 | 0 |
| REGPIN | 151,613,535 | 0 | 0 | 0 | 0 | 0 | 0 |
| Combined core | 26,231,407 | 98,597 | 26,116,026 | 1,087,982 | 0 | 0 | 0 |
| + TRACE | 26,132,334 | 73,939 | 26,037,944 | 1,059,147 | 0 | 0 | 0 |
| + WARD 16 MiB | 26,280,702 | 78,618 | 26,165,344 | 1,076,709 | 0 | 16 | 29,330 |
| + MAGIC | 26,091,830 | 107,597 | 25,966,944 | 1,096,561 | 70,360 | 16 | 52,937 |

RUNE sums the exact code length and decoded guest length of each successfully published translation, including repeats after invalidation or reclamation. Code includes entry gates, exits and relocation sequences. Slab alignment, unused capacity, auxiliary tables and untouched pack entries are excluded. These are equivalent ranges within a run. Cross-row guest coverage can differ. The Stage 2 archive lacks a matching guest-byte counter.

## Separate CNTVCT_EL0 profile

One additional final-configuration run per workload enabled `HEX_PROFILE=1`. Values are elapsed virtual counter ticks at 1,000,000,000 Hz summed across threads. The timer counts elapsed time independently of physical processor cycles. The profile is excluded from every timed median. [Raw counters](https://github.com/kaosjammo/triwizard/blob/main/results/stage3-profile.jsonl)

| Workload | Translated | Dispatch | Compile or materialise | Native EC | Total | Expansion |
|---|---:|---:|---:|---:|---:|---:|
| micro | 837,823,000 (58.14%) | 562,916,000 (39.06%) | 39,357,000 (2.73%) | 986,000 (0.07%) | 1,441,082,000 | 5,696 / 531 = 10.727× |
| openttd | 21,625,694,000 (55.56%) | 9,864,654,000 (25.34%) | 5,052,606,000 (12.98%) | 2,380,677,000 (6.12%) | 38,923,631,000 | 23,378,656 / 1,996,509 = 11.710× |

Execution spans the native block trampoline and every directly chained block. Dispatch includes lookup, guest exit handling and polling. Compilation includes translation or pack materialisation, allocation, unwind registration, publication and branch patching. EC spans native transfers until re-entry or thread termination, including waits. Timing starts at first guest dispatch. File opening and checksum validation precede it. Thread totals can overlap and instrumentation adds overhead. The profiled process wall times were 38.561 s for OpenTTD and 4.393 s for microbench.

Translated execution plus dispatch account for 80.90% of profiled OpenTTD time. Even with pack hits, translation and publication consumed 12.98%. The archived FEX and Box64EC medians were 12.793 and 12.003 s on OpenTTD, and 2.552 and 2.633 s on microbench. The fastest measured HEX OpenTTD configuration still took 2.65× the FEX time and 2.83× the Box64EC time. The profile identifies HEX's largest costs. No equivalent internal profiles of the other engines were collected, so it cannot apportion the gap causally. These figures do not predict native ARM64 performance.

## Correctness and stability

| Gate | Evidence |
|---|---|
| Release DLL | PASS. PE32+ AMD64 disk header, CHPE v2, 18 redirects, 20 exports, 55 ARM64EC COFF objects, zero forbidden registers, only ntdll.dll imported. A second invocation of the release script reproduced the timed DLL digest. |
| Bridge | PASS with REGPIN and TRACE enabled. Five-argument WriteFile, XMM6, one-byte SMC flush, 12 consecutive SEH resumes, adjustor forwarding, four workers with 20,000 atomic increments and 16 C++ throws with destructor clean-up and 32 restores. The fault fixture forces RBX into a pin without changing ZF and checks the recovered context. All 12 pin assertions passed. |
| Legacy mode | PASS on the release fault fixture. All five switches and the budget at zero selected SPELL with per-dispatch EC classification and polling. It recovered 12 faults, printed the expected line and exited zero. The historical timing row uses the original DLL. |
| Live memory stress | PASS. Win64 mem_stress.exe completed 128 passes over 8,192 rewritten blocks with HEX_CODE_CACHE_MB=2, exit zero, 80 WARD slabs and 1,047,170 CURSE blocks reclaimed. |
| OMEN | PASS independently of TRIWIZARD. SPELL and CHARM each passed 4,713 deterministic and 2,048 random cases with zero mismatches, plus 32 contract checks each. The disassembly check covered 1,211,337 instructions. The comparison tool's OMEN status refers only to its own workloads. |
| Rust tests | PASS. 39 HEX tests and 15 TRIWIZARD tests, including validation of the actual archived matrix and effective switches. |
| OpenTTD 16.0 | PASS on all 24 timed candidate saves and the separate MAGIC profile against TRIWIZARD's reference state. All 80 timed microbench checksums matched TRIWIZARD aba8e2f9. |
| Win32 GDI | PASS. The 800 × 600 screenshot has 132 colours. SHA-256 c923b967d8c732e5f76e86ecd6d26fe5a7183d645878e3437c2ac8f0f6882f41 matches the Stage 2 screenshot byte for byte. The loader trace showed hex.dll and zero FEX references. |

The direct stress run exited zero. A later test of the [stress wrapper](../crates/hex-rune/tests/mem_stress.sh) lost its parent shell with status 143 while the guest continued. That invocation is unscored. A fresh end-to-end wrapper run exited zero and confirmed both reclamation counts (local build logs under `.cache/stage3/` are gitignored).

### Save identity

All reference checks cover seed 12345, stored tick 1380, calendar day 712224, fraction 26, two towns, ten industries and the complete CITY and INDY record digests. **Whole-file byte identity fails.** The three archived Stage 2 HEX saves already have three distinct SHA-256 digests. Each timed result retains its file digest and parsed reference fields.

For a stronger comparison I replayed the [preserved DLL](https://github.com/kaosjammo/triwizard/blob/main/results/stage3-reference.jsonl) for 100 ticks and compared its uncompressed save against the third retained save of each candidate and the profile save. Each file was 88,976 bytes and matched its original JSONL digest. In all nine comparisons the only differences were inside the 32-byte `DATE.id` value at zero-based offsets 50,192 through 50,223. Excluding just that value yielded the same SHA-256 for every file, `2de427649a0414d6a3482177549284688637fccb72c69715cc7996578afbc5ea`. Earlier iterations retain the field checks and file hashes only. The replay is excluded from the historical median. [Save comparison receipts](https://github.com/kaosjammo/triwizard/blob/main/results/stage3-save-comparison.txt)

## Controls and reproducibility

The archived Stage 2 HEX reference was copied before any rebuild. Its SHA-256 matches all 13 archived HEX rows. One release DLL served all Stage 3 rows. Both builds share the same Git HEAD because the integrated sources are local working-tree changes. Use the binary hashes to distinguish them.

| Artefact | SHA-256 |
|---|---|
| Preserved Stage 2 DLL (`.cache/stage2-reference/hex.dll`) | `227f730d69d6a5e7136abc3d8f9c2f49244a80ceff8cb81f5db68efb5ba3d72a` |
| Stage 3 DLL (`.cache/stage3/hex.dll`) | `9d189e0cd81b844194a7d0b4c8cef88be7cb33079e42b17f62a5868da60d1cfc` |
| OpenTTD pack (`.cache/grimoires/openttd.hexpack`) | `a04a074f9c27d98ad990113ffcae9669ddc8e7e1542d31aa1fd83d703afc5c64` |

TRIWIZARD ran each configuration sequentially with a fresh private prefix, an untimed loader probe, seed 12345, tracing disabled, WINEDEBUG=-all and profiling off during timed trials. The historical reference used a 10-tick leg before each 100-tick leg and interleaved three engines. Stage 3 ran only the requested 100-tick leg and only HEX. The reference is historical and the candidate order was fixed, so cache warming, drift and run order can affect small differences. Three simulations per row are exploratory.

The runner explicitly forwards the five `HEX_CHARM_` switches CHAIN, IBC, DEADFLAGS, REGPIN and TRACE. Each defaults to one. Isolated rows enable just the named switch. Core enables the first four, followed by cumulative rows. WARD is enabled at 64 MiB by default. The bounded row changes the budget to 16 MiB. The final row also sets `HEX_GRIMOIRE` to the OpenTTD pack for both workloads. The separate profile repeats it with `HEX_PROFILE=1`. Unset the pack and set all five switches to zero with the budget unset or zero for the legacy path.

AOT is opt-in. Use only trusted packs. The loader validates the version, size, checksum and sorted directory and matches the PE timestamp, image size and entry RVA. The integrity checksum does not authenticate executable bytes. v1 uses flags 3 for the supplied pack, so its precompiled blocks use dead flags and pinning while runtime fallback also has trace fusion enabled. The loader validates relocations, links and unwind data for the requested block before publication. An early pilot exposed a block containing only elided operations. CURSE now accepts an empty trace map without attributing a guest fault to native prologue code. The pilot used an earlier binary and is excluded.

From HEX run `scripts/build-dll.sh`, then build TRIWIZARD with `cargo build --release --locked`. From TRIWIZARD run `scripts/stage3-ablation.sh <fresh-prefix>` followed by `scripts/stage3-report.sh <fresh-prefix>`. The comparison uses unmodified archived HEX rows so the two reference engines are not incorrectly scored as missing candidate trials. See [probe receipts](https://github.com/kaosjammo/triwizard/blob/main/results/stage3.probes.txt) and the individual JSONL rows for effective settings.
