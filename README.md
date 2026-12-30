# HEX

> **Experimental status:** HEX is an early-stage, experimental research prototype — not a production replacement for FEX-Emu or Box64. It targets 64-bit Win64 (`x86-64`) binaries only and has not yet been qualified on complex hardware-accelerated Direct3D/Vulkan games. Historical experimental branches (`feat/hex-compat-perf` and `feat/hex-rune-v2-perf`) remain preserved independently alongside unified `main` (`v0.2.0`).

HEX is an x86-64 → AArch64 dynamic binary translator packaged as a Windows ARM64EC PE32+ DLL (`hex.dll`) for [Hangover Wine](https://github.com/AndreRH/hangover) (`HODLL64=hex.dll`).

It is written from scratch in Rust (`no_std` + `alloc` runtime) and AArch64 assembly, without reusing code from FEX-Emu or Box64. The project's goal is to explore lean direct-to-AArch64 translation, hardware-assisted x86-TSO ordering, persistent trace caching, and strict differential verification for running Windows x86-64 binaries on ARM64 Linux and Android devices.

## Repository branches

To preserve independent engineering tracks cleanly for technical review, three branches are published on top of common base `d132ac1` (`fix(rune): default unset HEX_ENGINE to v2 and accept spell alias`):

| Branch | Tip / Role | Key differences | Verified host gates | Known branch-specific caveats |
|---|---|---|---|---|
| **`main` (`v0.2.0`)** | **Unified RUNE v2 release** | Consolidates `feat/hex-compat-perf` + `feat/hex-rune-v2-perf`, restores `HEX_ENGINE=stage3a` (engine-gated `CPUID`), adds ARM64X `.hexpthk` chaining, bit-exact inline CRT intrinsics (`HEX_CRT_INTRINSICS=1`), 2× macro-fused AES-CTR, 5 ALCHEMY silicon-cleared fusions, 3-slot `EaCache`, loop-header peeling, `CONTEXT_XSTATE` YMM preservation, and Grimoire `.rec` spill + lazy `hot.rs` PSS reductions. | 6/6 gates via `./scripts/verify-all.sh`: 57 unit tests; OMEN 6,761 + 442 cases / **486 mnemonics** (0 mismatches); 74 ARM64EC COFF objects; 7/7 `v2` & `stage3a` bridge tests; `mem_stress.sh` | `AVX`/`XSAVE` `CPUID` remains off until `XSAVE`/`XRSTOR` + remaining ~30 AVX2 mnemonics land; single-handset post-unification hardware data (`pixel-7-pro`). |
| **`feat/hex-compat-perf`** | Preserved experimental compatibility + ISA track (`8eee655`) | Pre-unification SSE2/x87/AVX2/PCMPSTR/AES-NI/PCLMUL/MOVBE & non-YMM `CPUID` track. | 53 unit tests; OMEN 34,254 cases / 486 mnemonics (0 mismatches); 70 COFF objects | Legacy `HEX_ENGINE=stage3a` fails on SSE4.2 (`PCMPESTRI`); lacks `publish_inner` MT fix and streaming Grimoire flush. |
| **`feat/hex-rune-v2-perf`** | Preserved experimental perf + concurrency track (`4fc67be`) | Pre-unification speculative FP windows, `xmm14`/`xmm15` remapping, `publish_inner` fix, streaming Grimoire flush. | 53 unit tests; OMEN 34,104 cases / 408 mnemonics (0 mismatches); 69 COFF objects | Baseline `CPUID` (`aes_hw=0`); `isa_avx2_fma3.exe` fails (`exit 29`); legacy `HEX_ENGINE=stage3a` times out at 360 s on 100k OpenTTD. |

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
| `HEX_PROFILE` | `0` | Enables per-phase `CNTVCT_EL0` instrumentation (`1` adds overhead; diagnostic only). |

## Current capabilities

- **ARM64EC ABI & Windows runtime**: Validated PE32+ AMD64 disk header, CHPE v2 metadata, 18 redirects, 20 exports, zero forbidden ARM64EC registers (`x13`, `x14`, `x18`, `x23`, `x24`, `x28`, `v16`–`v31`), only `ntdll.dll` imported. Supports SEH fault recovery (`ResetToConsistentState` restoring all GPRs, 128-bit XMMs, `CONTEXT_XSTATE` YMM high halves, and precise EFLAGS), C++ exception unwinding, multithreaded atomic execution, ARM64X `.hexpthk` fast-forward thunk chaining, and single-byte SMC invalidation.
- **x86-64 ISA coverage & advertised CPUID**: Baseline x86-64 integer/bit/shift/string/`LOCK` atomics, direct hardware x87, MMX, SSE–SSE4.2 (including hardware `CRC32C` and `PCMPESTRI`), `PCLMULQDQ`, `POPCNT`, `AES-NI` (with 2× macro-fused AES-CTR loop lowering), `BMI1/2`, and direct RUNE v2 lowering for ~155 AVX/AVX2/FMA3 mnemonics. OMEN covers **486** decoded mnemonics across 6,761 core + 442 ISA extension cases (0 mismatches).
- **Hardware x86-TSO & single-thread elision**: Full x86-TSO ordering is enabled by default for multithreaded processes using `LDAPR`/`STLR` (and `LDAPUR`/`STLUR` on `FEAT_LRCPC2` silicon) plus VEH unaligned-access self-healing on non-LSE2 CPUs. Single-threaded processes run barrier-free until a second thread is created (with immediate `hex_ward` invalidation).
- **ALCHEMY-verified microarchitecture fusions**: Includes five Z3-verified and Pixel 7 Pro silicon-cleared rules (`zero_set` `CSET`, `copy_first`/`compare_first` `CSEL`, `NOT; SAR` & `SHIFT; NOT` → `MVN`, `shift_logic`, and `narrow` zero-extension elision), while explicitly excluding `shift_add` after physical Cortex-A78/X1 benchmarking exposed a −20% to −43% regression.

## Current limitations

- **Conservative `AVX` / `XSAVE` `CPUID` mask**: Although Hangover Wine 12.0-rc3's `ntdll.dll` supports `CONTEXT_XSTATE` YMM0–15 (`RtlGetEnabledExtendedFeatures(~0) == 0x7`) and `crates/hex-rune/src/context.rs` now preserves `YmmContext`, [`crates/hex-rune/src/cpu.rs`](crates/hex-rune/src/cpu.rs) keeps `AVX=0`, `AVX2=0`, and `XSAVE=0` until `XSAVE`/`XRSTOR`, `XGETBV`, `CPUID` leaf `0x0d`, and ~30 remaining AVX2 mnemonics (`Vcmp*`, `Vptest`, `Vperm*`, `Vblend*`, `Vgather*`, `Vpmaskmov*`, etc.) are implemented. Non-YMM extensions (`SSE3`–`SSE4.2`, `PCLMUL`, `POPCNT`, `AES`, `BMI1/2`) are advertised on RUNE v2 (and automatically gated off when `HEX_ENGINE=stage3a`).
- **Remaining gap vs Native ARM64**: HEX v2 beats Native ARM64 on isolated memory-latency/streaming workloads (`mem_ptr_chase` 101.8%, `mem_stream_unaligned` up to 103–130% in ST mode), reaches 81–93% of Native on AES-NI, ChaCha20, LZ4, B-tree, and integer-SIMD kernels, and leads FEX (both TSO=1 and TSO=0) and Box64EC across speed, PSS, energy proxy, and sustained thermals — but does **not** beat Native ARM64 globally. Quantified structural ceilings include: (1) OpenTTD instruction/L1i density (`30.87B` vs Native `15.04B` retired ARM64 instructions, `187M` vs `63M` L1i misses), (2) compiler/ISA differences (ARM64 `FMADD` contraction vs SSE2 double-rounding; SSE2 lacking 32-bit `pmulld`), (3) ARM64EC's 14-live-XMM register ceiling (`v16..v31` forbidden), and (4) dual-image PSS overhead (`13.7 MiB` guest x64 `.text` + `7.7 MiB` RWX JIT slabs + `0.9 MiB` `hex.dll` + SEH metadata = `~31 MiB` above Native ARM64 on OpenTTD).
- **64-bit x86-64 only**: No 32-bit x86 / WOW64 translation support.
- **Limited real-world Windows game qualification**: End-to-end Windows testing covers the 7-test Win64 bridge suite, 17 cross-ISA/real-world/software-3D C workloads, Win32 GDI + `d3dcompiler_47.dll` HLSL compilation probes, and OpenTTD 16.0. Live hardware-accelerated Direct3D/DXVK/VKD3D games, anti-cheat, and complex launcher ecosystems have **not** yet been qualified.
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
1. `cargo test --workspace --locked` (57 unit & sustained tests across all crates)
2. `./scripts/verify-omen.sh` (6,761 core + 442 ISA extension cases across 486 mnemonics, 0 mismatches, 2.48M+ verified AArch64 instructions)
3. `./scripts/build-dll.sh` (74 ARM64EC COFF objects, 0 forbidden registers, 20 exports)
4. `HEX_ENGINE=v2 crates/hex-rune/tests/bridge.sh` (7-test Win64 SEH/SMC/atomics/C++ bridge)
5. `HEX_ENGINE=stage3a crates/hex-rune/tests/bridge.sh` (legacy Stage 3A regression guard)
6. `crates/hex-rune/tests/mem_stress.sh` (WARD/CURSE slab & directory reclamation stress test)

Additional stress and OpenTTD checks are documented in [`docs/openttd-stage2.md`](docs/openttd-stage2.md).

## Bare-metal Android benchmark evidence

Physical Android benchmarking is maintained in the companion repository [**TRIWIZARD**](https://github.com/kaosjammo/triwizard). Every figure below comes directly from committed raw JSONL logs, HTML dashboards, or reproduced Pixel 7 Pro runs in TRIWIZARD.

### 1. OpenTTD 16.0 100k-tick simulation (`pixel-7-pro`, Tensor G2 / GS201, Android 17)

- **Workload**: OpenTTD 16.0 Win64 (`90c82ddd0136`, paired native ARM64 `65a9ca9aeb01`), `busy-network.sav`, 100,000 − 20 = 99,980 paired ticks, `android-direct` Hangover Wine 12.0-rc3 (`b51c9870768e`), warm prefixes, shuffled order, full byte-identical canonical save verification (`2195e19eb756b5693f5fabec7e5c719d42e50daff0e7e9342cfd2f03aab02a7e`).
- **Latest unified release (`pixel7pro-forensics-unified-v2`, `v0.2.0`)**: [`pixel7pro-forensics-unified-v2.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-unified-v2.jsonl) ([HTML report](https://github.com/kaosjammo/triwizard/blob/main/reports/pixel7pro-forensics-unified-v2.html)), 3 iterations per engine, **0 forensics errors** across all 6 engines (`HEX_PROFILE=1` and `hex-stage3a` passing), HEX commit `4cbeadc` (`hex.dll` SHA-256 `1b51d5110b2c`).
- **Earlier milestones & preserved branch captures**: [`pixel7pro-forensics-3.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-3.jsonl) (`c185885`), [`pixel7pro-forensics-compat-perf.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-compat-perf.jsonl) (`8eee655`), and [`pixel7pro-forensics-rune-v2-perf.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-rune-v2-perf.jsonl) (`4fc67be`).

| Engine | Binary SHA-256 prefix | Median 100k Wall | Median Paired Δ | Throughput | vs FEX (TSO=1) | vs Native | Cycles (100k−20t)* | Insns (100k−20t)* | 9-PID PSS (100k) | Peak BIG °C | Policy GHz·s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Native ARM64 | `65a9ca9aeb01` | 4.739 s | 2.430 s | 41,136 tps | 204.7% | 100.0% | 7.26B | 15.04B | 153.1 MiB | 75 °C | 30.77 |
| **HEX v2 (`4cbeadc`, TSO=1)** | `1b51d5110b2c` | **7.155 s** | **4.273 s** | **23,400 tps** | **116.4%** | **56.9%** | **12.61B** | **30.87B** | **184.5 MiB** | **77 °C** | **41.99** |
| FEX (TSO=0) | `c374dbee9a58` | 7.305 s | 4.437 s | 22,535 tps | 112.1% | 54.8% | 13.40B | 32.28B | 188.1 MiB | 80 °C | 43.67 |
| FEX (TSO=1) | `c374dbee9a58` | 7.711 s | 4.975 s | 20,097 tps | 100.0% | 48.9% | 14.30B | 35.79B | 189.4 MiB | 79 °C | 45.18 |
| Box64EC | `16efb02c7c16` | 8.279 s | 5.577 s | 17,929 tps | 89.2% | 43.6% | 15.41B | 36.12B | 271.5 MiB | 81 °C | 47.64 |
| HEX Stage 3A (`4cbeadc`) | `1b51d5110b2c` | 68.147 s | 60.727 s | 1,646 tps | 8.2% | 4.0% | 172.52B | 320.13B | 200.3 MiB | 85 °C | 338.04 |

*\*User-mode cycles (`cpu-cycles:u`) and retired instructions (`instructions:u`) from un-multiplexed 3-event `simpleperf stat` batch 3 (`cpu-cycles:u,instructions:u,stalled-cycles-backend:u`), paired 100k − 20 tick delta. Policy `GHz·s` integrates Linux `cpufreq/stats/time_in_state` residency across all three clusters.*

### 2. 17-Kernel Diverse Cross-Workload & 5-Round Sustained Thermal/Energy Suite

Full per-kernel results (including transparent `HEX_CRT_INTRINSICS=0` opt-out A/B numbers, `d3dcompiler_47.dll` 10/10 HLSL, SSE4.2/BMI2, and AVX2/FMA3 probes) are published in TRIWIZARD's [`docs/cross-workload-results.md`](https://github.com/kaosjammo/triwizard/blob/main/docs/cross-workload-results.md): **17/17 bit-exact CRCs**, **60.7% of Native ARM64 geomean** (**1.25× FEX-TSO1**, **1.20× Box64EC**), **−3.6% R1→R5 thermal drift** (no throttling, vs FEX +3.6% / Box64EC +2.3%), and **125.08 GHz·s** compute energy proxy (**21.4% lower than Box64EC**, lower than FEX-TSO1).

### 3. Documented Unsuccessful Experiments & Microarchitecture Traps

- **Non-adjacent `AESE`/`AESMC` interleaving**: Separating `AESE` and `AESMC` across two interleaved AES-CTR blocks broke Cortex-X1 hardware macro-fusion (`17.3 ms → 22.6 ms`); keeping `AESE+AESMC` pairs adjacent dropped `app_aes128_hw` to `15.56–15.99 ms` (`91–93%` of Native).
- **Shifted `ADD` folding (`shift_add`)**: Physical ALCHEMY benchmarking on Pixel 7 Pro proved a −20% to −43% regression on Cortex-A78 and Cortex-X1 despite LLVM-MCA predicting wins on Cortex-A55; strictly excluded.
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
