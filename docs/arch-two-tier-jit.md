# Two-Tier JIT Architecture & General Scalar-FP Loop Widening (`HEX v0.5+` Research)

**Status:** Research design + host-verified opt-in prototypes (`HEX_TIERED=1`, `HEX_FP_WIDEN=1`)
**Baseline Reference:** `HEX v0.4.0` (`c5a34b6`) physical Pixel 7 Pro measurements & ALCHEMY Wave 6–7 OpenTTD instruction forensics
**Measurement Boundary:** All new numbers reported for `HEX_TIERED=1` and `HEX_FP_WIDEN=1` below are **host-only** (x86-64 compile benchmarks and `qemu-aarch64` execution). No physical Android silicon claims are inferred from host or QEMU timing.

---

## 1. Motivation & Empirical Problem Statement

Verified `HEX v0.4.0` silicon baselines on Pixel 7 Pro reveal two distinct structural bottlenecks that cannot both be solved by a single-tier eager optimizing JIT:

1. **Cold-code compile overhead (`jit_footprint = 12.0%` Native, OpenTTD startup/DLL work):**
   - ALCHEMY Wave 7 showed that in OpenTTD 16.0 (5,000 − 20 ticks), `hex.dll` compilation (`compile_trace_into_scratch`, `analyse_v2_into`, `clobbers_gpr`, multi-block `decode_region_into`, `peek_exits`) consumes a substantial fraction of whole-process instructions, paying **38.8–40.0M extra DLL instructions** for trace fusion alone (net-positive on 5,000 ticks at +274–279M instructions saved, but ambiguous/negative on short 200-tick runs).
   - Across all **63,942 `.pdata` functions** in OpenTTD 16.0 (13.71 MiB `.text`), stock `v0.4.0` compilation takes **1,395.41 ms** (`21.82 µs/entry`, host x86-64 release) and emits **22.07 MiB** of ARM64 code (`14.92 MiB` hot).
   - On `jit_footprint`, stock `v0.4.0` spends **257.3 ms** in `t_compile` (`45.6%` of total QEMU time) and hits **37,359** indirect-jump dispatcher returns (`257` frozen 3-way PIC sites across 256 megamorphic targets).

2. **Steady-state hot-loop instruction gap (`OpenTTD = 1.862×` Native retired instructions; `fp32_scalar_nbody = 52.5%`, `fp64_scalar_matmul = ~68%` Native):**
   - On OpenTTD 16.0 (100k − 20t), HEX retires **28.06B** instructions vs Native ARM64 `-O2`'s **15.06B** (`1.862×`), at `24,649 tps` (`62.3%` Native `39,555`, IPC `2.44` vs `2.07`).
   - ALCHEMY Wave 7 decomposed the translated arena excess across OpenTTD's hot owners:
     - **Control / dispatch boundaries (`E`)**: +164.9M (+112.4M non-branch near call/jmp/ret, +49.9M conditional, +4.1M direct)
     - **Compute / moves / ordering (`G`)**: +165.0M (+76.5M compute, +86.0M moves, +2.5M ordering)
     - **Flags / compares / width conversions (`D`)**: cross-edge flag materialisation and redundant zero-extensions
     - **Repeated loads & stack traffic (`A/B/C`)**: cross-block stack frame reloads and loop-invariant loads that single-pass trace codegen cannot hoist without SSA + alias/effect summaries
     - **Scalar-FP inner loops (`fp32_scalar_nbody`, `fp64_scalar_matmul`, AVCodec/SDL3 maps)**: scalar `addss/mulss/divss/sqrtss` and `*sd` loops under-utilise ARM64's 128-bit NEON datapath unless widened across independent iterations.

Separating **Tier-1 (ultra-fast baseline compilation)** from **Tier-2 (hot-only SSA + profile-guided optimizing compilation)** resolves the compile-time vs code-quality tension directly.

---

## 2. Two-Tier JIT Architecture

```
                     guest RIP miss in IBC / WARD
                                  │
                    ┌─────────────┴─────────────┐
                    │  Grimoire v2 RO+X hit?    │──yes──► Direct shared Tier-2 entry (0 compile)
                    └─────────────┬─────────────┘
                                  │ no
                    ┌─────────────┴─────────────┐
                    │  tier::is_promoted(rip)?  │──yes──► Tier-2 Optimizing Compiler
                    └─────────────┬─────────────┘         (SSA, PGO inline, PIC, FP widen)
                                  │ no
                                  ▼
                  ┌───────────────────────────────┐
                  │   Tier-1 Fast Baseline JIT    │
                  │  • decode_fast_block_into     │
                  │    (1-block, 0-alloc, 256B)   │
                  │  • Skip peek_exits / liveness │
                  │  • Skip loop passes & PIC     │
                  │  • Inline 5-insn countdown    │
                  └───────────────┬───────────────┘
                                  │
                       counter <= 0 (hot!)
                     ExitKind::TierPromote (11)
                                  │
                                  ▼
                  ┌───────────────────────────────┐
                  │   Tier-2 Promotion Pipeline   │
                  │  1. tier::mark_promoted(rip)  │
                  │  2. WARD revoke/swap entry    │
                  │  3. Recompile @ Tier-2        │
                  │  4. Patch incoming chains/IBC │
                  │  5. Record into Grimoire v2   │
                  └───────────────────────────────┘
```

### 2.1 Tier-1: Fast Baseline Compiler (`fast_tier1 = true`)

Tier-1 exists solely to minimize time-to-first-instruction and code-cache churn on cold/one-shot code:

1. **Zero-allocation single-block linear decoder (`Trace::decode_fast_block_into`):**
   - Replaces the legacy `!trace_fusion` fallback (`Trace::decode_inner`), which previously heap-allocated a fresh `Trace` + `LabelMap` + `Asm` and constructed a new `iced_x86::Decoder` per instruction.
   - Reads one contiguous 256-byte guest window, reuses `V2Scratch` vectors in place, skips all `LabelMap` insertions, sets `is_linear = true` and `blocks = 1`, and stops at the first control-flow terminator.
2. **Analysis bypass:**
   - Skips `peek_exits`, `liveness::analyse_v2_into`, `publish_alt` reachability, `addr_dep_elided` lookahead, `analyse_xmm_liveness`, `compute_xmm_remap`, `compute_spec_fp_windows`, all 10 loop recognisers, and `indirect_pic` stub registration.
3. **Inline entry countdown (7–8 hot instructions, 28–32 bytes):**
   ```asm
   movz/movk x6, #counter_addr   // 3–4 insns (process-lifetime AtomicI32 slot)
   ldr       w7, [x6]            // relaxed load (heuristic hotness counter)
   subs      w7, w7, #1
   b.le      cold_promote        // taken once when counter <= 0 -> ExitKind::TierPromote
   str       w7, [x6]            // skipped once triggered (no i32::MIN wrap or cache-line churn)
   ```
   - Placed at `a.pos() == 0` inside `compile_trace_into_scratch` (before instruction 0) with the `ExitKind::TierPromote` exit stub placed in the **cold** slab (`cold_offset..`), preserving exact `insn_map`, `flag_recipes`, `link_sites`, and `hex-curse` unwind metadata with zero manual offset shifting.
   - Uses `b.le` (not `b.eq`) so concurrent multi-threaded decrements across 0 still trigger promotion deterministically.
   - Because Tier-1 is single-block (`target_idx = None`), even tight single-block inner loops chain back to block entry and decrement the counter on every iteration, guaranteeing promotion of hot loops.
4. **Tier-1 never pollutes Grimoire v2:** Only promoted Tier-2 traces are persisted to disk caches.

### 2.2 Tier-2: Hot Loop/Trace SSA + Profile-Guided Optimization (Target Design)

Once an entry crosses the hotness threshold (and is verified hot rather than medium-frequency megamorphic traffic), Tier-2 has a generous compile budget (typically `<5–10%` of static blocks account for `>90%` of dynamic execution):

1. **Current Tier-2 (implemented in `HEX_TIERED=1` prototype):**
   - Full `v0.4.0` multi-block CFG trace fusion (`8` blocks / `96` guest insns), `peek_exits`, `analyse_v2_into` cross-edge dead-flag elimination, private-stack frame folding (`pfl` / `pf_gpr` / `priv_stack_fold`), `indirect_pic` 1–3 way inline polymorphic caches, `publish_alt` canonical entry sharing, and (when `HEX_FP_WIDEN=1`) general scalar-FP → NEON multi-lane widening.
2. **Next-Wave Tier-2 SSA & PGO Roadmap (for closing OpenTTD's `1.862×` gap):**
   - **SSA Region IR over hot loops/traces (`hex-charm::ssa`):**
     - Scope strictly to promoted Tier-2 regions (e.g., `<= 256` instructions, natural loops + hot superblocks) so compile latency never affects cold blocks.
     - **Dead-flag & compare-flag fusion across SSA phi merges:** eliminates cross-edge lazy-flag stores (`D` bucket) and reconstructs fault-time flags from SSA def-use chains.
     - **Private-stack scalar replacement of aggregates (SROA) + register promotion:** lifts non-escaping `[RSP+disp]` stack spills and local variables into free ARM64 callee-saved registers (`V2_GPRS` + unused XMMs), attacking ALCHEMY Wave 7's `B/C` + `G` (moves) buckets.
     - **Loop-invariant code motion (LICM) + address-expression CSE:** hoists repeated base/stride computations and proven-disjoint read-only/private loads (`MarkAllViewportsDirty`-class guarded loads with explicit alias guards).
     - **Profile-guided callee inlining & devirtualisation:** use `indirect_pic` observed target profiles (`1–3` dominant targets covering `62.14%` of OpenTTD signed indirect-dispatch delta in ALCHEMY Wave 6) to inline hot guarded callees and eliminate `CALL/RET` frame pushes, RAS checks, and ABI caller-save churn (`E` bucket, +112.4M instructions).
     - **Callee side-effect summaries (verified read-only/non-aliasing callees):** unlocks cross-call load forwarding (`CallVehicleTicks` rank 1 in ALCHEMY Wave 7, where calls currently force conservative invalidation).

### 2.3 Lessons from `HEX_TIERED=1` Prototype: Thresholds & Production Refinements

Empirical testing of our working `HEX_TIERED=1` prototype immediately exposed three critical engineering requirements for production deployment:

1. **Promotion-storm avoidance (`jit_footprint`):**
   - `jit_footprint` executes 256 distinct functions × 2,000 rounds = 512,000 indirect calls (`2,000` visits per function).
   - At a naive low threshold (`HEX_TIER2_THRESHOLD=128`), **1,539 of 1,898** Tier-1 blocks promoted mid-run, paying double compilation + 1,539 WARD invalidations (`chains_patched` jumped `1,596 → 5,911`, `t_compile` rose `257 ms → 366 ms`).
   - Raising the threshold to `4096` kept the 256 medium-hot functions in Tier-1 (`tier2_promoted = 2`), cutting **`t_compile` by −17.2%** (`257.3 ms → 212.9 ms`) and **`t_dispatch` by −23.3%** (`48.1 ms → 36.9 ms`, avoiding 262 useless megamorphic PIC trainings).
   - **Production fix:** Use **back-edge-weighted promotion** (decrement by `16` on loop back-edges, `1` on straight-line function entries, with threshold `2048–4096`): tight loops (`nbody`, `matmul`, OpenTTD inner ticks) still promote in `~128` loop trips, while 256-way flat dispatch workloads (`jit_footprint`) avoid promotion storms!
2. **Lightweight intra-block dead-flags on Tier-1:**
   - Setting `dead_flags = false` on Tier-1 emitted eager lazy-flag writes on every ALU op, expanding Tier-1 code size on OpenTTD `.pdata` to `3.98×` guest bytes (`5.27×` with countdown) vs Tier-2's `2.90×`, and inflating Tier-1 execution time on `jit_footprint` (`376 ms` vs `307 ms`).
   - **Production fix:** Add an O(N) single-pass intra-block backward bitmask scan (~25 lines, `<0.3 µs/block`) in Tier-1 so ALU ops overwritten before block exit skip lazy-flag stores without running full multi-block `analyse_v2_into`.
3. **In-place WARD entry upgrade (replacing `invalidate_range`):**
   - Today's prototype uses `hex_ward::invalidate_range(rip, 1)` for Tier-1 → Tier-2 promotion, which unlinks all incoming edges cleanly but triggers extra dispatcher returns during re-chaining.
   - **Production fix:** Add `hex_ward::upgrade_entry(rip, tier2_entry)` that atomically swaps the directory pointer and re-patches incoming chain sites directly to the Tier-2 entry without bouncing through the dispatcher.

---

## 3. Host-Only Measurements (`HEX_TIERED=1` & `HEX_FP_WIDEN=1`)

> **Disclaimer:** Every measurement below is **host-only** (x86-64 compile wall-clock or `qemu-aarch64` emulation). QEMU timing reflects dynamic instruction volume and host translation overhead, **not** physical ARM64 pipeline IPC, cache hierarchy, or energy on Pixel 7 Pro.

### 3.1 OpenTTD 16.0 `.pdata` Full-Image Compile Throughput (x86-64 Host Release, `tier_bench`)

Compiled all **63,942 `.pdata` entries** in OpenTTD 16.0 (`13.71 MiB` `.text`):

| Mode | Entries | Compile Time | µs / Entry | Speedup | Hot Code | Total Code | Code / Guest |
|---|---:|---:|---:|---:|---:|---:|---:|
| Tier-2 (`v0.4.0` stock: 8blk/96ins, deadflags, trace, PIC) | 63,942 | 1,395.41 ms | 21.82 µs | 1.00× | 14.92 MiB | 22.07 MiB | 2.90× |
| Tier-1 (`HEX_TIERED` fast baseline + countdown) | 63,942 | **272.31 ms** | **4.26 µs** | **5.12×** | **8.26 MiB** | 13.57 MiB | 5.27× |
| Tier-1 (pure fast baseline, no countdown) | 63,942 | 275.03 ms | 4.30 µs | 5.07× | 6.47 MiB | 10.25 MiB | 3.98× |

Tier-1 cuts cold-block compile latency by **80.5% (`5.12×` faster)** and cuts hot-slab footprint by **44.6%** across 63,942 real game functions.

### 3.2 Host QEMU Kernel Measurements (`cross_workload_suite`)

| Kernel | Config | QPC ms (QEMU) | `t_exec` ms | `t_compile` ms | `t_dispatch` ms | Tier-1 / Promoted | Checksum |
|---|---|---:|---:|---:|---:|---|---|
| `fp32_scalar_nbody` | Stock `v0.4.0` (`HEX_FP_WIDEN=0`) | 1,691.88 | 1,667.8 | 155.3 | 17.3 | — | `ffffffffffff3e34` |
| `fp32_scalar_nbody` | **`HEX_FP_WIDEN=1`** | **1,187.47** | **1,162.3 (−30.3%)** | 163.2 | 16.0 | — | `ffffffffffff3e34` (exact) |
| `fp32_scalar_nbody` | **`HEX_TIERED=1 HEX_FP_WIDEN=1`** | **1,240.76** | **1,183.4 (−29.0%)** | **132.9 (−14.4%)** | **13.6** | 117 / 7 | `ffffffffffff3e34` (exact) |
| `fp64_scalar_matmul` | Stock `v0.4.0` (`HEX_FP_WIDEN=0`) | 1,055.20 | 249.8 | 133.7 | 803.4 | — | `cdb6fe973df159f3` |
| `fp64_scalar_matmul` | `HEX_FP_WIDEN=1` | 1,054.43 | 248.4 | 129.4 | 804.4 | — | `cdb6fe973df159f3` (exact) |
| `jit_footprint` | Stock `v0.4.0` (`HEX_TIERED=0`) | 479.30 | 307.0 | 257.3 | 48.1 | — | `00094cc2484ff61c` |
| `jit_footprint` | `HEX_TIERED=1 THRESH=128` | 1,647.15 | 1,262.7 | 366.3 | 112.3 | 1,898 / 1,539 | `00094cc2484ff61c` (exact) |
| `jit_footprint` | `HEX_TIERED=1 THRESH=4096` | 523.96 | 376.5 | **212.9 (−17.2%)** | **36.9 (−23.3%)** | 1,645 / 2 | `00094cc2484ff61c` (exact) |
| `branch_vtable_vm` | Stock `v0.4.0` (`HEX_TIERED=0`) | 331.37 | 322.5 | 129.1 | 14.7 | — | `6847d27bc26193f1` |
| `branch_vtable_vm` | `HEX_TIERED=1 THRESH=128` | 495.29 | 458.6 | **116.8 (−9.6%)** | 16.4 | 144 / 38 | `6847d27bc26193f1` (exact) |
| `int_crypto_hash` | Stock `v0.4.0` (`HEX_TIERED=0`) | 48.10 | 34.8 | 133.2 | 14.3 | — | `ba0b51aeaa8c195e` |
| `int_crypto_hash` | `HEX_TIERED=1 THRESH=128` | 81.57 | 44.1 | **119.9 (−10.0%)** | **13.7** | 117 / 6 | `ba0b51aeaa8c195e` (exact) |

*(Note: on `fp64_scalar_matmul`, `t_dispatch = 803 ms` under `HEX_PROFILE=1` is dominated by 5,326 `llround` ARM64EC exit calls in the checksum loop rather than the `C += A*B` inner loop, which is already 6-wide NEON via `scaled.rs` / `fpwiden.rs`. On `branch_vtable_vm`, `HEX_TIERED=1` cut `t_compile` by −9.6% while paying extra Tier-1 execution before 38 hot blocks promoted.)*

---

## 4. General Scalar-FP → NEON Multi-Lane Loop Widening (`fpwiden.rs`)

### 4.1 Strict IEEE-754 & SEH Soundness Proof Summary

`crates/hex-charm/src/v2/fpwiden.rs` implements a general, non-workload-specific symbolic lane-value DAG widener (`[LaneVal; 4]` per XMM0..XMM13) that widens counted single-block scalar FP32 loops to 4-wide NEON `.4s` and FP64 loops to 2-wide NEON `.2d` (including compiler-unrolled element-indexed maps and 2-lane SLP-paired scalar loops).

| Soundness Property | Strict IEEE-754 Mechanism Enforced in `fpwiden.rs` | Differential Verification (OMEN) |
|---|---|---|
| **No FMA contraction** | `fmul` + `fadd`/`fsub` always emitted as separate NEON ops; unit test asserts zero `FMLA/FMLS/FMADD/FMSUB` words | Verified on exact binary64 witness `(1 + 2⁻²⁷)(1 − 2⁻²⁷) − 1 = 0.0` (FMA gives `−2⁻⁵⁴`) |
| **No FP reassociation** | Reduction accumulators (`acc = acc op term`) updated in strict iteration order `lane 0 → 1 → ... → W-1` via scalar `fadd/fsub/fmul` | Verified on non-associative cancellation witness `[1e16, 1.0, -1e16, 1.0, ...]` |
| **Subnormals & x86 `MXCSR.DE`** | Runtime guard enforces `MXCSR` RN/masked/DAZ=0/FTZ=0 and host `FPCR` RN/FZ=0/DN=0. During widened chunk, `FPCR.FZ=1` is set temporarily (restored on exit) so ARMv8-A sets `FPSR.IDC\|UFC\|IOC` (`0x89`) on *any* subnormal input (required to match x86 `MXCSR.DE` bit 1!), subnormal output, or invalid op | Verified on smallest subnormals (`0x1`, `0x80000001`), underflow, overflow, `-0.0` |
| **Exact x86 NaN payloads & `-qNaN`** | Backward reachability rejects any dead FP op. Store loops check `FPSR & 0x89` + `fcmeq` + `uminv` **before** any `str q` or `idx` advance (zero dirty memory on abort). Pure reductions check `FPSR & 0x89` + `fcmp` on all accumulators at chunk exit and roll back `idx`, `FPSR`, and `v0..v13` | Verified on `+qNaN`, `-qNaN`, `sNaN`, `0/0`, `Inf/Inf`, `sqrt(-1)`, pre-loop NaN acc |
| **Alias / disjointness guards** | Every write stream is runtime-checked against every distinct stream mod 4096 (`((p_w - p_o + B - 1) & 0xfff) < 2B - 1`), catching even distinct virtual aliases of the same physical page; read-before-write identical RMW (`c[j] += ...`) allowed safely | Verified on `dst == a` (exact RMW), `dst == a + 4`, `dst == a - 4`, `c == b + 16` |
| **SEH / 4 KiB page-fault safety** | Runs only after 1 ordinary scalar trip proves access to every stream's current 4 KiB page; bounds chunk by `min_s((-next_ptr_s) & 4095)`. Tails (`0..W-1`) and page crossings execute on the exact scalar loop | Verified on hardware-enforced page-end test (`dst` ends at exact `DATA + 4096`) and trip counts `1, 3, 4, 5, 7, 11, 13, 17` |
| **Exact 128-bit XMM state & ARM64EC ABI** | Saves `v0..v13` on host stack; reconstructs all 128 bits of every written XMM from lane `W-1` of the last committed batch; uses strictly `v0..v15` and scratch GPRs `x6, x7, x9, x10, x12` | **40/40 OMEN differential cases, 0 mismatches**; `15,192` disassembled words, 0 forbidden regs, 0 unknown encodings |

### 4.2 Strict IEEE-754 vs Opt-In Fast-Math Boundary (Quantified)

| Optimization | Strict IEEE-754 Safe? | Reason / Witness | Potential Upside | Default Policy |
|---|---:|---|---|---|
| Element-wise FP32 4-wide / FP64 2-wide map (`fadd/fsub/fmul/fdiv/fsqrt`) | **YES** | Independent lanes execute identical IEEE-754 ops in exact order | **2×–4×** FP throughput (1.44× measured QEMU `t_exec` on `nbody` with ordered reduce) | Safe under `HEX_FP_WIDEN=1` |
| Widened parallel body + lane-ordered scalar reduction | **YES** | Preserves exact `(((acc + t0) + t1) + t2) + t3` rounding order | **1.4×–2.8×** on compute-heavy reductions (`nbody`) | Safe under `HEX_FP_WIDEN=1` |
| Vector tree reduction (`v_acc += v_term` + horizontal `faddp`) | **NO** | Reassociates FP addition: `(1e16 + (-1e16)) + 1.0 = 1.0 ≠ ((1e16 + 1.0) + (-1e16)) = 0.0` | Additional ~1.3×–2× on light dot-products (`sum += a[i]*b[i]`); <10% extra on heavy `nbody` | **Forbidden by default** (requires explicit opt-in fast-math contract) |
| FMA contraction (`fmla.4s` / `fmla.2d`) | **NO** | Eliminates intermediate rounding: `(1+2⁻²⁷)(1-2⁻²⁷)-1 = 0` vs `−2⁻⁵⁴` | ~1.3×–1.6× on pure FMA-bound kernels (`matmul`) | **Forbidden by default** (requires explicit opt-in fast-math contract) |
| Reciprocal-sqrt approximation (`frsqrte` + NR) | **NO** | 1–2 ULP drift vs exact IEEE-754 `fsqrt` + `fdiv` | ~1.5×–2.0× on `nbody` (`fsqrt` + `fdiv` latency) | **Forbidden by default** |

---

## 5. Realistic Performance Ceilings vs the `2× Native` North Star

Being rigorous about architectural physics is essential:

### 5.1 Where Dynamic Translation + Tier-2 SSA *Can* Match or Exceed Static Native ARM64 `-O2`

1. **Runtime-specialised FP & SIMD loops (`fp32_scalar_nbody`, `fp64_scalar_matmul`, `int_simd_image`, `app_3d_rasterizer`):**
   - Static native `-O2` compiles scalar C loops (or `#pragma loop vectorize(disable)` / un-aliased pointers without `__restrict__`) to scalar code because static alias analysis cannot prove pointer disjointness at compile time.
   - HEX's dynamic runtime alias/page guards (`fpwiden.rs`, `scaled.rs`, ALCHEMY Wave 5's 4×24 tiled matmul at `52,002` insns vs `84,480` native, and 4-wide N-body at `6,418` insns vs `21,504` native) **can legitimately exceed static native `-O2` by `1.4×–3.3×`** on these loops with 100% strict IEEE-754 correctness!
2. **Profile-guided devirtualisation & cross-module inlining (`branch_vtable_vm`, OpenTTD virtual ticks):**
   - Static native `-O2` without LTO/PGO cannot inline across DLL boundaries or devirtualise monomorphic virtual calls. A Tier-2 PGO JIT with guarded target specialization can eliminate call/indirect-branch overhead that static `-O2` pays.
3. **Single-thread TSO elision & runtime CPU-feature specialization:**
   - Dynamically specialising to the exact running microarchitecture (LSE2, LRCPC2, SVE/NEON, single-thread private memory) beats generic baseline ARM64 binaries built for ARMv8.0-A.

### 5.2 Genuine Architectural & Physical Ceilings (Honest Limits)

1. **OpenTTD 16.0 (`1.862×` Native retired instructions today):**
   - ALCHEMY Wave 7 proved quantitatively that OpenTTD's excess instructions are **broadly distributed** across 479+ owners (top 20 functions cover only `276M / 697M` = `39.6%` of the gap to `1.0×` parity).
   - Even with full Tier-2 SSA + PGO inlining + private-stack SROA + guarded indirect dispatch + callee effect summaries:
     - **Realistic near-term ceiling on OpenTTD:** cutting retired instructions from `1.86×` → **`~1.15×–1.30×` Native**, which (combined with HEX's higher IPC from trace layout and reduced icache pressure) translates to **`~85%–100%` of Native ARM64 `-O2` throughput** (`~33,000–40,000 tps` on Pixel 7 Pro).
     - **Why `2.0×` Native on OpenTTD is NOT achievable via local JIT peepholes alone:** ALCHEMY Wave 7 proved that matching `2.0×` Native at equal CPI requires cutting **1.04B** of `1.39B` arena instructions (`−75%`), which would require shrinking translated x86-64 code to **half** the dynamic instruction count of Clang `-O2` ARM64 — impossible on branch-heavy integer C++ simulation code without algorithmic / whole-program PGO+LTO re-layout exceeding Clang `-O2` itself (and even native Clang PGO+LTO on OpenTTD typically yields `~1.10×–1.25×`, not `2.0×`).
2. **17-Kernel Suite Geomean (`67.0%` Native today):**
   - Realistic Tier-2 + `fpwiden` + calibrated Tier-1 + lock/atomic improvements ceiling: **`~90%–115%` Native geomean** (exceeding `1.0×` Native on vectorisable FP/SIMD kernels like `int_simd_image`, `fp64_scalar_matmul`, `fp32_scalar_nbody`, while approaching `85%–95%` Native on integer/branch/memory-bound kernels and `~60%–80%` on `jit_footprint` and `mt_lock_contention`).
3. **Hard ISA / Memory-Model Floors:**
   - **x86 TSO on multi-threaded contended atomics (`mt_lock_contention` `35.5%` Native):** x86's stronger memory model requires `LDAPR`/`STLR` or LSE barriers that native ARM64 C++ relaxed/acquire-release code omits.
   - **80-bit x87 extended precision (`x87_legacy_fp`):** software emulation of 64-bit significand rounding has a fundamental arithmetic floor on ARM64 (no hardware 80-bit FPU).
   - **Precise asynchronous SEH & SMC semantics:** maintaining exact x86 architectural register/flag reconstruction at every faulting instruction limits aggressive cross-store instruction reordering.

---

## 6. Recommended Next Implementation Wave (for P1 / Silicon Validation)

1. **Wave A (Immediate Silicon Win — Low Risk):**
   - Validate `HEX_FP_WIDEN=1` on Pixel 7 Pro across the 17-kernel suite (`fp32_scalar_nbody`, `fp64_scalar_matmul`, `fp32_simd_raytrace`) to measure real Cortex-X1/A78/A55 speedups and energy (`GHz·s`).
   - Add a 25-line linear intra-block dead-flag scan to Tier-1 (`fast_tier1`) and back-edge-weighted promotion (`threshold = 2048`, loop weight `16×`), then benchmark `HEX_TIERED=1` on `jit_footprint` and OpenTTD 20t / 100k-20t on Pixel 7 Pro.
2. **Wave B (Core Tier-2 SSA Foundation):**
   - Add `hex_ward::upgrade_entry` (zero-bounce Tier-1 → Tier-2 atomic slot swap).
   - Build a scoped Tier-2 SSA pass over promoted hot traces focusing first on: (a) cross-edge dead-flag + compare fusion, (b) non-escaping private-stack SROA into `V2_GPRS`, and (c) 1–3 target PGO callee inlining from `indirect_pic` target tables.
