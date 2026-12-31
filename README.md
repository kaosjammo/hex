# HEX

> **Experimental status:** HEX is an early-stage, experimental research prototype — not a production replacement for FEX-Emu or Box64. It targets 64-bit Win64 (`x86-64`) binaries only and has not yet been qualified on complex hardware-accelerated Direct3D/Vulkan games. Preserved experimental branches (`feat/hex-compat-perf`, `feat/hex-rune-v2-perf`, `feat/hex-jit-wave7`, `feat/hex-pic-wave7`, `feat/hex-jit-wave8`, `feat/hex-jit-wave9`, `feat/hex-runtime-wave9`, `feat/hex-adaptive-x87-v030`, `feat/hex-fp-simd-wave10`, `feat/hex-pss-wave10`, and `research/adaptive-x87`) remain preserved independently alongside unified `main` (`v0.4.0`).

HEX is an x86-64 → AArch64 dynamic binary translator packaged as a Windows ARM64EC PE32+ DLL (`hex.dll`) for [Hangover Wine](https://github.com/AndreRH/hangover) (`HODLL64=hex.dll`).

It is written from scratch in Rust (`no_std` + `alloc` runtime) and AArch64 assembly, without reusing code from FEX-Emu or Box64. The project's goal is to explore lean direct-to-AArch64 translation, hardware-assisted x86-TSO ordering, persistent trace caching, and strict differential verification for running Windows x86-64 binaries on ARM64 Linux and Android devices.

## Repository branches

To preserve independent engineering tracks cleanly for technical review, unified `main` (`v0.4.0`) sits alongside preserved experimental branches:

| Branch | Tip / Role | Key differences | Verified host gates | Known branch-specific caveats |
|---|---|---|---|---|
| **`main` (`v0.4.0`)** | **Unified RUNE v2 release (Waves 2–9 + Adaptive x87)** | Adds clean-room **adaptive binary80 x87** + hardware-guarded speculative FP loops (`fploop.rs`/`scaled.rs`) + `NtContinue`/`NtContinueEx` continuation bridge + tiered 128-by-64 wide division, **Wave 8** `InsnMeta` + `LiveScratch` (−17.4% host compile time) + silicon-cleared Wave 2 NEON `PSHUFD`/Copy+`PCMPEQ/PMIN/PUNPCK`/`carry_pair`/`select_neg` peepholes, **Wave 9 JIT** (`arm64_may_write_gpr` MT `EaCache`, `BaseIdxDisp` `FEAT_LRCPC2`-safe, `CDQ/CQO/XOR+IDIV/DIV` fusion, `ras_checked_in` fixpoint, `loop_hdr_cf_bridge`, 8/16-bit `emit_alu` & `CMOVcc`), and **Wave 9 Runtime** (`RoSpanCache` seqlock+`ro_gen`+ARMv8.3 `SeqCst` fence, `#hex_v2_fast_qpc`, full byte-verified static MSVC CRT stubs), on top of `v0.3.0` (`CODEGEN_REV = 89`). | 6/6 gates via `./scripts/verify-all.sh`: 82 ARM64EC COFF objects (0 forbidden regs, 20 exports); OMEN **191,942** cases across **708 mnemonics** (0 mismatches); Win64 `v2` (incl. x87 callbacks/edits/APCs/fploop, AVX2/XSAVE/SEH, PIC, QPC/CRT, `HEX_JIT_MAP`) & `stage3a` bridges; `mem_stress.sh` | Single-handset physical verification (`pixel-7-pro`); `mt_lock_contention` (`35.5%` Native) & `fp32_simd_raytrace`/`app_3d_rasterizer` (`~48–51%` Native) are active Wave 10 targets; 64-bit Win64 only. |
| **`feat/hex-adaptive-x87-v030`** | Preserved Adaptive x87 port (`9087731`) | Clean-room binary80 x87, `fploop.rs`, `scaled.rs`, `continuation.rs` ported onto `v0.3.0`. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Consolidated into `main` (`v0.4.0`). |
| **`feat/hex-jit-wave9`** | Preserved Wave 8–9 JIT track (`2e9fe0c`) | `InsnMeta` + `LiveScratch`, Wave 2 silicon-cleared peepholes, MT `EaCache`/`BaseIdxDisp`/div-prep/`ras_checked_in`. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Consolidated into `main` (`v0.4.0`). |
| **`feat/hex-runtime-wave9`** | Preserved Wave 9 runtime track (`4319d4a`) | `RoSpanCache` seqlock + `fence(SeqCst)`, `#hex_v2_fast_qpc`, full-body static MSVC CRT stubs. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Consolidated into `main` (`v0.4.0`). |
| **`feat/hex-fp-simd-wave10`** | Preserved Wave 10 FP/SIMD track (`37b3b6e`) | Exact XMM lane liveness, spilled-XMM `v14` cache, all-256 `SHUFPS`/`PSHUFD`, 4-cycle `MOVMSKPS+TEST+JE`, indexed NEON `FMUL`, `CVTTSS2SI` zero-branch fix. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Pending Wave 10 unification (`v0.5.0`) + silicon run. |
| **`feat/hex-pss-wave10`** | Preserved Wave 10 PSS track (`bebd764`) | Coalesced 1 MiB `LargeArenaPool`, `16..=4096 B` slab classes, alt-entry `PageNode` elimination, 64B `PicEntry`, non-blocking `grimoire_v2` trim. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Pending Wave 10 unification (`v0.5.0`) + silicon run. |
| **`feat/hex-compat-perf`** | Historical pre-`v0.2.0` ISA track (`8eee655`) | Pre-unification SSE2/x87/AVX2/PCMPSTR/AES-NI/PCLMUL/MOVBE track. | 53 unit tests; OMEN 486 mnemonics (0 mismatches) | Legacy `HEX_ENGINE=stage3a` fails on SSE4.2 (`PCMPESTRI`). |
| **`feat/hex-rune-v2-perf`** | Historical pre-`v0.2.0` perf track (`4fc67be`) | Pre-unification speculative FP windows, `xmm14`/`xmm15` remapping, streaming Grimoire flush. | 53 unit tests; OMEN 408 mnemonics (0 mismatches) | Baseline `CPUID` (`aes_hw=0`); `stage3a` times out on 100k OpenTTD. |

Both historical experimental branches are preserved untouched on `origin` so reviewers can compare them directly against unified `main`.

## Architecture

HEX is organised as a Rust workspace of eight crates plus ARM64EC assembly trampolines. Each component keeps its thematic project name:

| Component | Crate | Role |
|---|---|---|
| **State** | [`crates/hex-state`](crates/hex-state) | Shared `GuestState` layout (GPRs, lazy EFLAGS, XMM/YMM, x87, MXCSR), lazy flag reconstruction, and ARM64EC `CONTEXT` mapping. |
| **SPELL** | [`crates/hex-spell`](crates/hex-spell) | Baseline single-block translator and low-level AArch64 instruction encoder (`A64`). |
| **CHARM** | [`crates/hex-charm`](crates/hex-charm) | Optimising JIT backend: RUNE v2 direct A64 lowering, multi-block CFG/trace fusion, leaf `CALL` inlining, global lazy flags, dead-flag analysis, hardware TSO lowering, and the zero-allocation `V2Scratch` compiler arena (plus legacy Stage 3A IR path). |
| **WARD** | [`crates/hex-ward`](crates/hex-ward) | RWX JIT code-cache slab allocator inside a contiguous 64 MiB VA reservation (keeping slabs within ARM64 ±128 MiB `B`/`BL` reach), direct-branch patch tracking, shared per-slab revocation stubs, and bounded-memory slab reclamation (`HEX_CODE_CACHE_MB`). |
| **CURSE** | [`crates/hex-curse`](crates/hex-curse) | Lock-free RCU translation directory with delta-encoded unwind arenas and 24-byte `BlockMeta` shards, self-modifying-code (SMC) page/range invalidation, and precise fault-PC / `FlagRecipe` recovery metadata for SEH and C++ exceptions. |
| **MAGIC** | [`crates/hex-magic`](crates/hex-magic) | Offline PE `.text`/`.pdata` instruction profiler and Grimoire pack tooling. |
| **RUNE** | [`crates/hex-rune`](crates/hex-rune) | `no_std` ARM64EC DLL runtime (`hex.dll`), CHPE v2 metadata and Wine ABI trampolines, inline ARM64EC call bridge, `NtQueryVirtualMemory` read-only page cache, VEH unaligned-TSO self-healer (`tso_guard`), and **Grimoire v2** (`HEXGRIM2`) zero-`mmap` streaming persistent on-disk trace cache. |
| **OMEN** | [`crates/hex-omen`](crates/hex-omen) | Differential verification suite comparing translated AArch64 execution (under `qemu-aarch64`) against native host x86-64 execution, plus `llvm-objdump` static encoding verification. |

### Execution pipeline (RUNE v2)

1. **Wine entry**: Hangover Wine loads `hex.dll` via `HODLL64=hex.dll`, verifies its CHPE v2 header and 20 ARM64EC exports, and enters guest code through `BeginSimulation` / `DispatchJump` / `ExitToX64`.
2. **Lookup & Grimoire v2**: RUNE checks WARD's translation table. On a warm miss, it binary-searches an in-memory Grimoire v2 directory and streams trace payloads through a 64 KiB sliding `NtReadFile` window (zero file-backed `mmap` PSS overhead), releasing the reader automatically once warmup settles.
3. **Direct A64 compilation**: CHARM decodes x86-64 instructions (`iced-x86`) into a linear/CFG trace (with up to 22-instruction read-only leaf `CALL` inlining, post-call fall-through continuation, and full pre-EC wrapper inlining) inside a reusable per-thread `V2Scratch` arena and emits AArch64 directly into a split hot/cold WARD slab.
4. **Lazy flags & hardware TSO**: Arithmetic/logic operations keep flags in AArch64 `NZCV` or deferred `V2ThreadCtx` lazy-flag slots (`[x16, #-0x80..]`), eliding dead writes and materialising full x86 `EFLAGS` only on consumers or faults. Ordered memory accesses use `LDAPR`/`STLR` (or Armv8.4-A `FEAT_LRCPC2` `LDAPUR`/`STLUR` when `LSE2 + LRCPC` are detected), with barrier elision for verified read-only pages (`.rdata`/`.text`), address-dependent load chains (`LDR ->addr-> LDAPR`), and thread-private stack ops (`PUSH`/`POP`/`CALL`/`RET`). On non-LSE2 CPUs, a first-chance Vectored Exception Handler (`tso_guard`) patches faulting unaligned ordered sites in place to an aligned fallback.
5. **Hardware RAS, chaining & inline EC transitions**: Guest `CALL` and `RET` pair natively on ARM64's Hardware Return Address Stack (`BL`/`BLR` -> `RET` with a 64-deep 2 KiB-aligned `sp` shadow window and 3-frame mismatch resync); direct branches patch in place across WARD's contiguous 64 MiB VA arena; indirect jumps probe a lazily allocated 64 KiB 2-way inline IBC; calls into native ARM64EC Wine DLLs execute through an inline trampoline and matching `RET` in `RetToEntryThunk` without round-tripping through Rust.

### Runtime environment controls

| Variable | Default | Purpose |
|---|---|---|
| `HEX_ENGINE` | `v2` (when unset) | Selects backend (`v2`, `stage3a`, or `spell` / `stage2`). |
| `HEX_CACHE` | `1` | Enables/disables the Grimoire v2 persistent trace cache (`0` to disable). |
| `HEX_CACHE_DIR` | `%TEMP%` | Directory for `.grimoire` cache files when `HEX_CACHE=1`. |
| `HEX_CRT_INTRINSICS` | `1` | Enables bit-exact inline ARM64EC CRT stubs (`memcpy`/`memset`/`memcmp`/`strcmp`/`strlen`/`fabs*`/`floor*`/`ceil*`/`trunc*`/`round*`/`sqrt*`/`lroundf`/`llround`); set `0` for A/B opt-out. |
| `HEX_SINGLE_THREAD` | `1` | Enables barrier-free single-threaded translation until the process spawns a second thread (auto-revoked on `CreateThread`/`ThreadInit`). |
| `HEX_CODE_CACHE_MB` | `64` | WARD JIT slab budget in MiB before reclamation. |
| `HEX_INDIRECT_PIC` | `1` (on v2 with `ibc && chain`) | Enables self-patching 1–3 target inline PIC for indirect `CALL`/`JMP` with automatic megamorphic freeze (`0` for A/B opt-out). |
| `HEX_LOOP_ALIGN` | `0` | Optional hot loop-header alignment in bytes (`0`, `16`, or `32`) for microarchitectural fetch-alignment calibration. |
| `HEX_JIT_MAP` | unset | Opt-in path for zero-hot-path-overhead JIT perf-map export (`<host_lo> <size> <guest_rva>`) for `simpleperf record` guest-RVA attribution. |
| `HEX_PROFILE` | `0` | Enables per-phase `CNTVCT_EL0` instrumentation (`1` adds overhead; diagnostic only). |

## Current capabilities

- **ARM64EC ABI & Windows runtime**: Validated PE32+ AMD64 disk header, CHPE v2 metadata, 18 redirects, 20 exports, zero forbidden ARM64EC registers (`x13`, `x14`, `x18`, `x23`, `x24`, `x28`, `v16`–`v31`), only `ntdll.dll` imported. Supports SEH fault recovery (`ResetToConsistentState` restoring all GPRs, 128-bit XMMs, `CONTEXT_XSTATE` YMM0–15 high halves, canonical `FlagOp::from_u8` `0..=27` recipes, and precise EFLAGS), C++ exception unwinding, multithreaded atomic execution, ARM64X `.hexpthk` fast-forward thunk chaining, and single-byte SMC invalidation.
- **x86-64 ISA coverage & advertised CPUID**: Baseline x86-64 integer/bit/shift/string/`LOCK` atomics, direct hardware x87, MMX, SSE–SSE4.2 (including hardware `CRC32C` and `PCMPESTRI`), `PCLMULQDQ`, `POPCNT`, `AES-NI` (with 2× macro-fused AES-CTR loop lowering), `BMI1/2`, `F16C`, `ADX`, and full RUNE v2 **AVX / AVX2 / FMA3 / `XSAVE*` / `XRSTOR*` / `FXSAVE*` / `XGETBV` / `CPUID 0x0d`** lowering (automatically gated off when `HEX_ENGINE=stage3a`). OMEN covers **639** decoded mnemonics across 6,761 core + 1,470 ISA extension cases (0 mismatches).
- **Hardware x86-TSO & single-thread elision**: Full x86-TSO ordering is enabled by default for multithreaded processes using `LDAPR`/`STLR` (and `LDAPUR`/`STLUR` on `FEAT_LRCPC2` silicon) plus VEH unaligned-access self-healing on non-LSE2 CPUs. Single-threaded processes run barrier-free until a second thread is created (with immediate `hex_ward` invalidation).
- **ALCHEMY-verified microarchitecture fusions & loop/dispatch passes**: Includes Z3-verified and Pixel 7 Pro silicon-cleared fusions (`zero_set`, `copy_first`/`compare_first` `CSEL`, `NOT; SAR` / `MOV; NOT; SAR` / `SHIFT; NOT` → `MVN`, `shift_logic`, `narrow`), `STP` store pairing, `PrivStackBitSetFold` (private-stack constant loop folding), unified Z3-checked `CheckedStripMineLoop` (`i32`/`i64`/`f32`/`f64`, zero FMA/reassociation), and self-patching 1–3 target `HEX_INDIRECT_PIC`, while explicitly excluding `shift_add` (−20% to −43% on Cortex-A78/X1) and unguarded `LDP` pairing (`ldp32-split-feed` −7% to −13% across Cortex-A55/A78/X1).

## Current limitations

- **Remaining gap vs Native ARM64**: HEX v2 `v0.4.0` cuts OpenTTD retired ARM64 instructions to **`1.862×` Native** (`28.06B` vs `15.06B`) and retired cycles to **`1.579×` Native** (`11.49B` vs `7.28B`, IPC `2.44`), reaches **62.3% of Native ARM64 throughput** (`24,649` vs `39,555 tps`, `116.7%` FEX-TSO1, `113.3%` FEX-TSO0, `133.1%` Box64EC) and **100.6% of Native ARM64 on `x87_legacy_fp`** (`3.83` vs `3.85 ms`, `13.18×` FEX-TSO1; 3/17 kernels now beat Native on Pixel 7 Pro: `mt_parallel_compute` `101.6%`, `mem_stream_unaligned` `100.9%`, `x87_legacy_fp` `100.6%`), while maintaining lowest translator PSS (`175.2 MiB` vs Native `157.5 MiB`) and energy proxy (`41.23 GHz·s` on 17-kernel 5-round sustained vs Native `34.41`, FEX `44.78`, Box64EC `46.65`) — but does **not** beat Native ARM64 globally. Quantified structural bottlenecks include: (1) `mt_lock_contention` (`35.5%` Native, targeted by Wave 10 `FEAT_LSE` atomics), `fp32_simd_raytrace`/`app_3d_rasterizer` (`~48–51%` Native, targeted by Wave 10 FP/SIMD), and `jit_footprint` (`12.0%` Native), (2) OpenTTD residual transfer/move/addressing instruction inflation (`1.862×` insns), (3) ARM64EC's 14-live-XMM register ceiling (`v16..v31` forbidden), and (4) Android SELinux `PROT_EXEC` enforcement causing ~49.4 MiB of 8-way per-process PE `.text` duplication across Wine's 9 PIDs (targeted by DroidDeck-HEX's shared sealed `memfd` cache).
- **64-bit x86-64 only**: No 32-bit x86 / WOW64 translation support.
- **Limited real-world Windows game qualification**: End-to-end Windows testing covers the Win64 bridge suite (including AVX2/XSAVE/PIC/JIT-map/SEH/MT/C++ throws), 17 cross-ISA/real-world/software-3D C workloads, Win32 GDI + `d3dcompiler_47.dll` HLSL compilation probes, and OpenTTD 16.0. Live hardware-accelerated Direct3D/DXVK/VKD3D games, anti-cheat, and complex launcher ecosystems have **not** yet been qualified.
- **Fixed-base Grimoire v2 cache**: Cached traces are keyed on image identity and virtual address; ASLR rebasing falls back to runtime JIT compilation instead of relocating cached blocks.
- **Target environment**: Tested on Linux x86-64 (via `qemu-aarch64` for automated verification) and unrooted Android ARM64 devices under Hangover Wine 12.0-rc3. Native Windows-on-ARM (`xtajit64.dll` replacement) has not been tested.

## Reproducible setup and build

All host toolchains and test inputs are pinned by SHA-256 in [`scripts/toolchain.lock`](scripts/toolchain.lock) and installed locally into `.toolchain/` and `.cache/` (nothing touches system directories).

### Prerequisites (Linux x86-64 host)

- `bash`, `curl`, `tar`, `xz`, `unzip`, `bsdtar` (or `dpkg-deb`), `python3`, `git`
- Rust stable toolchain (edition 2024; `setup.sh` pins `1.101.0` if stable differs)
- **Rust nightly toolchain with `rust-src`** (required by `scripts/build-dll.sh` for `-Z build-std=core,alloc --target arm64ec-pc-windows-msvc`):
  ```bash
  rustup toolchain install nightly --profile minimal --component rust-src
  ```
- Alternatively, [`Dockerfile`](Dockerfile) builds a self-contained `debian:trixie-slim` (`linux/amd64`) environment and runs the toolchain setup and smoke test.

### Build steps

```bash
# 1. Fetch pinned Rust targets, LLVM-MinGW, Hangover Wine 12.0-rc3 ARM64 sysroot,
#    QEMU 10.0.13 user-mode, and OpenTTD 16.0 Win64 into .toolchain/ and .cache/
./scripts/setup.sh

# 2. Export local PATH, sysroot, and QEMU wrapper variables for this shell
source scripts/env.sh

# 3. Verify toolchain, Rust cross-targets, and Hangover Wine baseline smoke checks
./scripts/smoke.sh

# 4. Build and verify target/hex-dll/hex.dll (runs PE/CHPE/forbidden-register checks)
./scripts/build-dll.sh
```

## Testing methodology

Run all six mandatory host verification gates with a single command (see [`COORDINATION.md`](COORDINATION.md)):

```bash
./scripts/verify-all.sh
```

This runs:
1. `cargo test --workspace --locked` (135 unit & sustained tests across all crates)
2. `./scripts/verify-omen.sh` (191,942 differential cases across 708 mnemonics, 0 mismatches, 53M+ verified AArch64 instructions)
3. `./scripts/build-dll.sh` (82 ARM64EC COFF objects, 0 forbidden registers, 20 exports)
4. `HEX_ENGINE=v2 crates/hex-rune/tests/bridge.sh` (Win64 SEH/x87/fploop/AVX2/XSAVE/PIC/QPC/CRT/`HEX_JIT_MAP`/SMC/atomics/C++ bridge)
5. `HEX_ENGINE=stage3a crates/hex-rune/tests/bridge.sh` (legacy Stage 3A regression guard)
6. `crates/hex-rune/tests/mem_stress.sh` (WARD/CURSE slab & directory reclamation stress test)

Additional stress and OpenTTD checks are documented in [`docs/openttd-stage2.md`](docs/openttd-stage2.md).

## Bare-metal Android benchmark evidence

Physical Android benchmarking is maintained in the companion repository [**TRIWIZARD**](https://github.com/kaosjammo/triwizard). Every figure below comes directly from committed raw JSONL logs, HTML dashboards, or reproduced Pixel 7 Pro runs in TRIWIZARD.

### 1. OpenTTD 16.0 100k-tick simulation (`pixel-7-pro`, Tensor G2 / GS201, Android 17)

- **Workload**: OpenTTD 16.0 Win64 (`90c82ddd0136`, paired native ARM64 `65a9ca9aeb01`), `busy-network.sav`, 100,000 − 20 = 99,980 paired ticks, `android-direct` Hangover Wine 12.0-rc3 (`b51c9870768e`), warm prefixes, shuffled order, full byte-identical canonical save verification (`2195e19eb756b5693f5fabec7e5c719d42e50daff0e7e9342cfd2f03aab02a7e`).
- **Latest unified release (`v0.4.0`, physical Pixel 7 Pro, `hex.dll` SHA-256 `4ce68495f6f9` at `952be90`; post-review strict-mode `#MF`/`ScalarMiss` guard `f67d47cdaec7` at `936bc8f`/`229ae4f` verified 6/6 host gates)**:
  - **OpenTTD 100k−20t (3 rounds, 100% canonical save parity `2195e19eb756`)**: `HEX v0.4.0` **`24,649 tps`** (`2.653 s` 20t startup, `6.730 s` 100k wall) = **`62.3%` Native** (`39,555 tps`), **`116.7%` FEX-TSO1** (`21,114`), **`113.3%` FEX-TSO0** (`21,753`), **`133.1%` Box64EC** (`18,516`). Dedicated unmultiplexed 2-counter PMU dropped to **`28.06B` retired insns (`1.862×` Native `15.06B`, `−1.81B` vs `v0.3.0`, `−12.8%` vs FEX-TSO0 `32.19B`)** and **`11.49B` cycles (`1.579×` Native `7.28B`, IPC `2.44`)**; 9-PID PSS `175.2 MiB` (`openttd.exe` `84.9 MiB`) vs Native `157.5 MiB` (`67.2 MiB`), FEX-TSO0 `183.8 MiB`.
  - **17-Kernel 5-Round Sustained (`pixel-7-pro`, 17/17 x86-exact CRCs)**: **`1.03×` vs `v0.3.0`**, **`1.51×` FEX-TSO1**, **`1.37×` Box64EC** (`67.0%` Native geomean, `65.3%` `HEX_CRT_INTRINSICS=0`), **`41.23 GHz·s`** (`34.41` Native, `44.78` FEX-TSO1, `46.65` Box64EC; `THERM_STATUS=0`). Three kernels beat Native ARM64: **`mt_parallel_compute` `101.6%`**, **`mem_stream_unaligned` `100.9%` (`4.23×` FEX)**, and **`x87_legacy_fp` `100.6%` (`3.83` vs `3.85 ms`, `1.78×` vs `v0.3.0`, `13.18×` FEX-TSO1, `2.15×` Box64EC)**; `app_aes128_hw` reached `97.0%`, `jit_footprint` improved `+10%` (`1.28×` FEX, `1.01×` Box64EC), `fp32_simd_raytrace` `+14%`, `fp64_scalar_matmul` `+6%` (`2.13×` FEX). Known open regression/gap: `mt_lock_contention` (`35.5%` Native, `0.81×` vs `v0.3.0`, actively addressed in Wave 10 `FEAT_LSE`).
- **Full committed 6-engine forensics baseline (`pixel7pro-forensics-v030`, `v0.3.0`)**: [`pixel7pro-forensics-v030.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-v030.jsonl) ([HTML report](https://github.com/kaosjammo/triwizard/blob/main/reports/pixel7pro-forensics-v030.html)), 3 iterations per engine, **0 forensics errors** across all 6 engines, HEX commit `eb9aaf4` (`hex.dll` SHA-256 `0af35de2d512`).
- **Prior unified release (`v0.2.0`) & preserved branch captures**: [`pixel7pro-forensics-unified-v2.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-unified-v2.jsonl) (`4cbeadc`), [`pixel7pro-forensics-3.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-3.jsonl) (`c185885`), [`pixel7pro-forensics-compat-perf.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-compat-perf.jsonl) (`8eee655`), and [`pixel7pro-forensics-rune-v2-perf.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-rune-v2-perf.jsonl) (`4fc67be`).

| Engine | Binary SHA-256 prefix | Median 100k Wall | Median Paired Δ | Throughput | vs FEX (TSO=1) | vs Native | Cycles (100k−20t)* | Insns (100k−20t)* | 9-PID PSS (100k) | Peak BIG °C | Policy GHz·s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Native ARM64 | `65a9ca9aeb01` | 4.768 s | 2.546 s | 39,263 tps | 192.7% | 100.0% | 7.20B | 15.01B | 162.9 MiB | 67 °C | 30.69 |
| **HEX v2 (`v0.3.0`, TSO=1)** | `0af35de2d512` | **6.900 s** | **4.145 s** | **24,120 tps** | **118.4%** | **61.4%** | **12.21B** | **29.87B** | **181.4 MiB** | **75 °C** | **41.38** |
| FEX (TSO=0) | `c374dbee9a58` | 7.337 s | 4.487 s | 22,281 tps | 109.3% | 56.7% | 13.37B | 32.10B | 189.0 MiB | 74 °C | 43.01 |
| FEX (TSO=1) | `c374dbee9a58` | 7.681 s | 4.907 s | 20,377 tps | 100.0% | 51.9% | 14.29B | 35.75B | 184.9 MiB | 73 °C | 44.49 |
| Box64EC | `16efb02c7c16` | 8.203 s | 5.471 s | 18,273 tps | 89.7% | 46.5% | 15.80B | 36.12B | 272.3 MiB | 74 °C | 47.52 |
| HEX Stage 3A (`v0.3.0`) | `0af35de2d512` | 68.134 s | 60.724 s | 1,646 tps | 8.1% | 4.2% | 171.55B | 324.04B | 197.2 MiB | 76 °C | 336.73 |

*\*User-mode cycles (`cpu-cycles:u`) and retired instructions (`instructions:u`) from dedicated un-multiplexed 2-counter `simpleperf stat` batch 0 (`EXACT` across all 6 engines), paired 100k − 20 tick delta. Policy `GHz·s` integrates Linux `cpufreq/stats/time_in_state` residency across all three clusters. Compared to `v0.2.0` (`4cbeadc`), `v0.3.0` (`eb9aaf4`) improved HEX v2 across all four axes on Pixel 7 Pro: throughput `23,400 → 24,120 tps` (`56.9% → 61.4%` Native), retired instructions `30.87B → 29.87B` (`2.053× → 1.990×` Native), cycles `12.61B → 12.21B`, 9-PID PSS `184.5 → 181.4 MiB` (`anon_rw_private` `−5.1 MiB`), policy energy `41.99 → 41.38 GHz·s`, and peak BIG `77 → 75 °C`.*

### 2. 17-Kernel Diverse Cross-Workload & 5-Round Sustained Thermal/Energy Suite

Full per-kernel results (including transparent `HEX_CRT_INTRINSICS=0` opt-out A/B numbers, `d3dcompiler_47.dll` 10/10 HLSL, SSE4.2/BMI2, and AVX2/FMA3 probes) are published in TRIWIZARD's [`docs/cross-workload-results.md`](https://github.com/kaosjammo/triwizard/blob/main/docs/cross-workload-results.md): **17/17 bit-exact CRCs**, **60.7% of Native ARM64 geomean** (**1.25× FEX-TSO1**, **1.20× Box64EC**), **−3.6% R1→R5 thermal drift** (no throttling, vs FEX +3.6% / Box64EC +2.3%), and **125.08 GHz·s** compute energy proxy (**21.4% lower than Box64EC**, lower than FEX-TSO1).

### 3. Documented Unsuccessful Experiments & Microarchitecture Traps

- **Non-adjacent `AESE`/`AESMC` interleaving**: Separating `AESE` and `AESMC` across two interleaved AES-CTR blocks broke Cortex-X1 hardware macro-fusion (`17.3 ms → 22.6 ms`); keeping `AESE+AESMC` pairs adjacent dropped `app_aes128_hw` to `15.56–15.99 ms` (`91–93%` of Native).
- **Shifted `ADD` folding (`shift_add`)**: Physical ALCHEMY benchmarking on Pixel 7 Pro proved a −20% to −43% regression on Cortex-A78 and Cortex-X1 despite LLVM-MCA predicting wins on Cortex-A55; strictly excluded.
- **Unguarded `LDP` pairing & store-forwarding sensitivity**: Physical ALCHEMY Wave 3 calibration on Pixel 7 Pro (A55/A78/X1) proved `ldp32-split-feed` regresses −7.2% to −13.0% across all three cores (and `ldp32-split-bare` −25.0% on A55), while `stp32`/`stp64` feed loops exhibit store-to-load forwarding stalls on A78/X1; `LDP` pairing remains disabled.
- **Over-sized traces (`16 blocks / 256 insns`)**: Inflated OpenTTD JIT code (+15%), L1i misses, and branch misses (~5% slowdown); restored to `8 blocks / 96 insns`.
- **Unconditional Grimoire MT pre-marking**: Forced TSO barriers onto single-threaded phases of mixed binaries (`mem_stream_unaligned` 3.2× regression); gated to `entry_count >= 4096 && code_size >= 1 MiB`.
- **`Cvtps2pd`/`Cvtpd2ps` native `fcvtl`/`fcvtn`**: Missed x86 `MXCSR.DE` denormal-operand flag (36 OMEN mismatches); reverted to exact `hex-spell` lowering.

**Important measurement caveats**:
- **Warm Grimoire v2 caching**: On `hex-v2` iteration 1, the 20-tick leg compiles cold (`3.909 s`) and populates the Grimoire v2 cache; the 100k-tick leg (`7.250 s`) and warm/warm iterations 2–3 (`7.139 s` / `7.155 s`, `22,444` / `23,400 ticks/s`) run warm. The reported median paired delta (`4.273 s`, `23,400 ticks/s`) is from warm/warm iteration 3, not the cold-short/warm-long skew in iteration 1.
- **Single handset**: Committed post-unification hardware evidence covers one non-LSE2 handset (Pixel 7 Pro / Tensor G2, Android 17). Committed Snapdragon 8 Gen 3 (`galaxy-z-fold6`) data in TRIWIZARD (`fold6-live1.jsonl`) predates these optimisations and has not yet been re-measured.

## Areas where experienced contributors would help

- **Completing AVX / AVX2 / XSAVE support**: Implementing `XSAVE`/`XRSTOR`, `XGETBV`, `CPUID` leaf `0x0d`, and the remaining ~30 VEX/AVX2 mnemonics (Hangover Wine `CONTEXT_XSTATE` YMM round-trip preservation is already wired in `crates/hex-rune/src/context.rs`).
- **Real-world Windows game & Wine compatibility**: Exercising Direct3D/DXVK/VKD3D titles, Windows thread-pool / COM / RPC workloads, and diagnosing ARM64EC/SEH/Wine boundary edge cases.
- **Closing the remaining OpenTTD instruction & L1i gap vs Native ARM64**: Loop-aware register allocation across CFG blocks, polymorphic inline indirect-call caches, and microarchitecture-gated ALCHEMY rewrites.
- **ASLR-independent Grimoire v2 caches & broader silicon**: Relocatable trace caches, testing on LSE2 + `FEAT_LRCPC2` hardware (Snapdragon 8 Gen 3 / 8 Elite), native Windows-on-ARM, and evaluating 32-bit WOW64 feasibility.

## Additional documentation

- [`docs/arm64ec-abi.md`](docs/arm64ec-abi.md) — ARM64EC PE/CHPE v2 ABI notes and register contract.
- [`docs/openttd-stage2.md`](docs/openttd-stage2.md) — OpenTTD 16.0 Win64 setup, GDI frame capture, and verification steps.
- [`docs/openttd-profile.md`](docs/openttd-profile.md) — Static PE `.text`/`.pdata` opcode frequency scan for OpenTTD 16.0.
- [`docs/magic2-investigation.md`](docs/magic2-investigation.md) — Architectural and competitive feasibility notes on profile-guided / AOT compilation.
- [`docs/stage3-ablation.md`](docs/stage3-ablation.md) & [`docs/rune-v2-prototype.md`](docs/rune-v2-prototype.md) — Earlier QEMU-hosted ablation history.
- [`crates/hex-omen/README.md`](crates/hex-omen/README.md) — OMEN differential test runner details.

## AI-assisted development

HEX and TRIWIZARD were built using AI-assisted software development workflows directed, reviewed, and iterated by the maintainer. All architectural decisions, instruction lowerings, and runtime changes are validated against deterministic automated checks: the OMEN differential oracle against native x86-64 hardware, static PE/CHPE and disassembly verification, the Win64 SEH/SMC/concurrency bridge suite, and byte-identical simulation checks on physical Android devices.

## License

MIT — see [`LICENSE`](LICENSE).
