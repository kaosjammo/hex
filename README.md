# HEX

> **Experimental status:** HEX is an early-stage, experimental research prototype — not a production replacement for FEX-Emu or Box64. It targets 64-bit Win64 (`x86-64`) binaries only, has not yet been qualified on complex Direct3D/Vulkan games, and has two active experimental development branches alongside `main` (detailed below).

HEX is an x86-64 → AArch64 dynamic binary translator packaged as a Windows ARM64EC PE32+ DLL (`hex.dll`) for [Hangover Wine](https://github.com/AndreRH/hangover) (`HODLL64=hex.dll`).

It is written from scratch in Rust (`no_std` + `alloc` runtime) and AArch64 assembly, without reusing code from FEX-Emu or Box64. The project's goal is to explore lean direct-to-AArch64 translation, hardware-assisted x86-TSO ordering, persistent trace caching, and strict differential verification for running Windows x86-64 binaries on ARM64 Linux and Android devices.

## Repository branches

To preserve independent engineering tracks cleanly for technical review, three branches are published on top of common base `d132ac1` (`fix(rune): default unset HEX_ENGINE to v2 and accept spell alias`):

| Branch | Tip / Role | Key differences vs `main` | Verified host gates | Known branch-specific caveats |
|---|---|---|---|---|
| **`main`** | Baseline RUNE v2 (`d132ac1` + docs) | Conservative baseline `CPUID` (SSE2 + CX16 + RDTSCP); RUNE v2 default engine; Stage 3A fallback intact. | 53 unit tests; OMEN 34,104 cases / 408 mnemonics (0 mismatches); 69 ARM64EC COFF objects; 7/7 bridge tests | Baseline `CPUID` leaves SSE4.2/BMI2/AES-NI unadvertised; pre-Sprint-6 FP/x87 codegen. |
| **`feat/hex-compat-perf`** | Compatibility + ISA + perf track (`8eee655`, 8 commits) | Fixes SSE2 (`SQRTPS`/`PD`, `PMULUDQ`), x87/`FNSTENV`, AVX2 EA cache clobber, and SSE4.2 `PCMPSTR`; adds hardware AES-NI, `PCLMULQDQ`, `MOVBE`; upgrades non-YMM `CPUID` (SSE3–SSE4.2, BMI1/2, POPCNT, LZCNT, MOVBE, host-gated AES/PCLMUL); lazy FPCR/FPSR + `ColdFpNan`, direct x87 fast path, bracketed stack `may_fault` elision. | 53 unit tests; OMEN 34,254 cases / **486 mnemonics** (0 mismatches); 70 ARM64EC COFF objects; 7/7 bridge tests | Legacy `HEX_ENGINE=stage3a` fails on SSE4.2 binaries (e.g. OpenTTD `PCMPESTRI`) because `CPUID` advertises SSE4.2 while only RUNE v2 lowers it. Does not include the `publish_inner` MT fix or streaming `grimoire_v2` flush from `feat/hex-rune-v2-perf`. |
| **`feat/hex-rune-v2-perf`** | Peak perf + concurrency + memory track (`4fc67be`) | Zero-`MRS-FPSR` speculative hardware FP windows + `ExitKind::FpDeopt`; global `MXCSR.DAZ` specialization; trace-local `xmm14`/`xmm15` remapping into ARM64EC-legal `v0..v13` with `FLAG_XMM_REMAP` SEH recovery; `FlagOp::FpCmp` sinking; `publish_inner` multi-thread trace-publication race fix; 64 KiB streaming `grimoire_v2` flush + `mt=1` cache pre-enable. | 53 unit tests; OMEN 34,104 cases / 408 mnemonics (0 mismatches); 69 ARM64EC COFF objects; 7/7 bridge tests | Keeps baseline `CPUID` (no AES-NI: `app_aes128_hw` reports `aes_hw=0`); `isa_avx2_fma3.exe` exits non-zero (`exit 29`, missing the AVX2 fixes in `feat/hex-compat-perf`); legacy `HEX_ENGINE=stage3a` times out at 360 s on 100k-tick OpenTTD. |

Both feature branches are preserved independently rather than prematurely merged so reviewers can inspect, build, and benchmark each design trade-off in isolation.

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
| `HEX_CODE_CACHE_MB` | `64` | WARD JIT slab budget in MiB before reclamation. |
| `HEX_PROFILE` | `0` | Enables per-phase `CNTVCT_EL0` instrumentation (`1` adds overhead; diagnostic only). |

## Current capabilities

- **ARM64EC ABI & Windows runtime**: Validated PE32+ AMD64 disk header, CHPE v2 metadata, 18 redirects, 20 exports, zero forbidden ARM64EC registers (`x13`, `x14`, `x18`, `x23`, `x24`, `x28`, `v16`–`v31`), only `ntdll.dll` imported. Supports SEH fault recovery (`ResetToConsistentState` restoring all GPRs, 128-bit XMMs, and precise EFLAGS), C++ exception unwinding, multithreaded atomic execution, and single-byte SMC invalidation.
- **x86-64 ISA coverage**:
  - `main`: Baseline x86-64 integer/bit/shift/string/`LOCK` atomics, x87, MMX, SSE/SSE2, plus direct RUNE v2 lowering for BMI1/BMI2, SSSE3, SSE4.1/4.2 (including hardware `CRC32C`), and AVX/AVX2/FMA3. OMEN verifies **408** decoded mnemonics.
  - `feat/hex-compat-perf`: Adds SSE4.2 `PCMPSTR`, ARMv8 hardware Crypto lowering for AES-NI and `PCLMULQDQ`, `MOVBE`, x87/`FNSTENV` fixes, and verified non-YMM `CPUID` advertisement. OMEN verifies **486** decoded mnemonics.
- **Hardware x86-TSO**: Full x86-TSO ordering is enabled by default using `LDAPR`/`STLR` (and `LDAPUR`/`STLUR` on `FEAT_LRCPC2` silicon) plus VEH unaligned-access self-healing on non-LSE2 CPUs.

## Current limitations

- **AVX / XSAVE `CPUID` remains off on all branches**: Advertising AVX/AVX2/FMA3 safely requires plumbing extended YMM high-half state through Wine's ARM64EC `CONTEXT` and exception paths. On `main` and `feat/hex-rune-v2-perf`, [`crates/hex-rune/src/cpu.rs`](crates/hex-rune/src/cpu.rs) conservatively advertises only SSE2 + CX16 + RDTSCP; `feat/hex-compat-perf` advertises verified non-YMM extensions (up through SSE4.2, BMI1/2, MOVBE, and host-gated AES/PCLMUL) while still keeping `AVX`/`AVX2`/`FMA`/`XSAVE` off.
- **64-bit x86-64 only**: No 32-bit x86 / WOW64 translation support.
- **Limited real-world Windows game qualification**: End-to-end Windows testing currently covers the 7-test Win64 bridge suite, 17 cross-ISA/real-world/software-3D C workloads, Win32 GDI + `d3dcompiler_47.dll` HLSL compilation probes, and OpenTTD 16.0 (headless deterministic simulation and Win32 GDI frame capture). Live hardware-accelerated Direct3D/DXVK/VKD3D games, anti-cheat, and complex launcher ecosystems have **not** yet been qualified.
- **Unreconciled experimental branches**: `feat/hex-compat-perf` and `feat/hex-rune-v2-perf` have complementary strengths and distinct regressions on legacy `HEX_ENGINE=stage3a` (see the branch table above); they have not yet been unified.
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

```bash
source scripts/env.sh

# 1. Workspace unit tests (53 tests across all crates)
cargo test --workspace --locked

# 2. Differential ISA oracle + llvm-objdump disassembly check
#    (main & feat/hex-rune-v2-perf: 34,104 cases, 408 mnemonics;
#     feat/hex-compat-perf: 34,254 cases, 486 mnemonics; 0 mismatches, 0 forbidden regs)
./scripts/verify-omen.sh

# 3. Rebuild hex.dll and run the 7-test Win64 integration bridge under Hangover Wine
#    (SEH 12-fault recovery, read-only XADD fault, 1-byte SMC flush, hello.exe,
#     synthetic EC adjustor forwarding, 4-thread 20k atomics, 16 C++ throws)
./scripts/build-dll.sh
HEX_ENGINE=v2 crates/hex-rune/tests/bridge.sh
```

Additional stress and OpenTTD checks are documented in [`docs/openttd-stage2.md`](docs/openttd-stage2.md) and [`crates/hex-rune/tests/mem_stress.sh`](crates/hex-rune/tests/mem_stress.sh).

## Bare-metal Android benchmark evidence

Physical Android benchmarking is maintained in the companion repository [**TRIWIZARD**](https://github.com/kaosjammo/triwizard). Every figure below comes directly from committed raw JSONL logs, HTML dashboards, or reproduced Pixel 7 Pro runs in TRIWIZARD.

### 1. OpenTTD 16.0 100k-tick simulation (`pixel-7-pro`, Tensor G2 / GS201, Android 17)

- **Workload**: OpenTTD 16.0 Win64 (`90c82ddd0136`, paired native ARM64 `65a9ca9aeb01`), `busy-network.sav`, 100,000 − 20 = 99,980 paired ticks, `android-direct` Hangover Wine 12.0-rc3 (`b51c9870768e`), warm prefixes, shuffled order, 3 iterations per engine, full byte-identical canonical save verification (`2195e19eb756b5693f5fabec7e5c719d42e50daff0e7e9342cfd2f03aab02a7e`).
- **Important**: Always compare engines **within the same shuffled run** (using paired `vs FEX (TSO=1)` and `vs Native` ratios), because absolute wall times shift 6–12% across sessions with device thermal state.

#### Baseline `main` (`pixel7pro-forensics-3`, HEX `c185885`, full PMU + smaps)

Raw log: [`pixel7pro-forensics-3.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-3.jsonl) · [HTML dashboard](https://github.com/kaosjammo/triwizard/blob/main/reports/pixel7pro-forensics-3.html)

| Engine | Binary SHA-256 prefix | Median 100k Wall | Median Paired Delta | Median Throughput | vs FEX (TSO=1) | vs Native | Cycles (100k − 20t)* | Retired Insns (100k − 20t)* | Total PSS (100k) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Native ARM64 | `65a9ca9aeb01` (exe) | 4.289 s | 2.482 s | 40,283 ticks/s | 193.5% | 100.0% | 7.29B | 15.00B | 157.8 MiB |
| **HEX v2 (TSO=1, `c185885`)** | `073f654b2e10` | **6.375 s** | **4.089 s** | **24,452 ticks/s** | **117.5%** | **60.7%** | **12.17B** | **30.66B** | **180.3 MiB** |
| FEX (TSO=0) | `c374dbee9a58` | 6.754 s | 4.483 s | 22,304 ticks/s | 107.2% | 55.4% | 13.37B | 32.19B | 182.9 MiB |
| FEX (TSO=1) | `c374dbee9a58` | 7.207 s | 4.803 s | 20,815 ticks/s | 100.0% | 51.7% | 14.18B | 35.83B | 183.9 MiB |
| Box64EC | `16efb02c7c16` | 7.685 s | 5.361 s | 18,650 ticks/s | 89.6% | 46.3% | 15.40B | 36.20B | 266.7 MiB |
| HEX Stage 3A (`c185885`) | `073f654b2e10` | 66.906 s | 60.310 s | 1,658 ticks/s | 8.0% | 4.1% | 171.93B | 313.46B | 188.5 MiB |

*\*Un-multiplexed 3-event `simpleperf stat` batch 3 (`cpu-cycles:u,instructions:u,stalled-cycles-backend:u`), paired 100k − 20 tick delta.*

#### Experimental branches (`pixel7pro-forensics-compat-perf` and `pixel7pro-forensics-rune-v2-perf`)

| Run / Branch (HEX `dll_sha256` prefix) | Native ARM64 (100k / delta) | **HEX v2** (100k / delta / tps) | FEX TSO=1 (100k / delta / tps) | Box64EC (100k / delta / tps) | HEX v2 vs FEX (TSO=1) | HEX v2 vs Native | Legacy `hex-stage3a` status |
|---|---|---|---|---|---:|---:|---|
| [`compat-perf`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-compat-perf.jsonl) · `8eee655` (`b362e79d19d0`) | 4.890 s / 2.723 s | **7.338 s / 4.307 s / 23,211** | 7.660 s / 4.763 s / 20,990 | 8.331 s / 5.562 s / 17,976 | **110.6%** | **63.2%** | **FAIL (3/3)** `exit 29` on SSE4.2 `PCMPESTRI` |
| [`rune-v2-perf`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-rune-v2-perf.jsonl) · `4fc67be` (`eb33696408ec`) | 4.742 s / 2.570 s | **7.097 s / 4.499 s / 22,223** | 7.635 s / 4.665 s / 21,433 | 8.256 s / 5.418 s / 18,452 | **103.7%** | **57.1%** | **FAIL (3/3)** `exit 124` (360 s timeout on 100k leg) |

*Note: In both branch runs, all passing engines matched the canonical OpenTTD save SHA-256 bit-for-bit across all 3 iterations; TRIWIZARD retained the `hex-stage3a` failures and therefore skipped the separate PMU/smaps forensics pass for those two runs. Interactive HTML reports: [`pixel7pro-forensics-compat-perf.html`](https://github.com/kaosjammo/triwizard/blob/main/reports/pixel7pro-forensics-compat-perf.html) and [`pixel7pro-forensics-rune-v2-perf.html`](https://github.com/kaosjammo/triwizard/blob/main/reports/pixel7pro-forensics-rune-v2-perf.html).*

### 2. Multi-workload & ISA compatibility matrix (`pixel-7-pro`, 3 interleaved rounds)

TRIWIZARD's supplementary C suites (`scripts/run-cross-workloads-android.sh`, full tables in [`docs/cross-workload-results.md`](https://github.com/kaosjammo/triwizard/blob/main/docs/cross-workload-results.md)) highlight where each experimental branch wins and where FEX / Box64EC / Native remain faster:

- **Compatibility & probes**:
  - `feat/hex-compat-perf` (`8eee655`): **17/17** cross/realworld-3D workloads exact CRC match with FEX-TSO1; `isa_sse42_bmi2.exe` passes (`26.43 ms` vs FEX `19.65 ms`, Box64EC `24.85 ms`, exact CRC); `isa_avx2_fma3.exe` passes (`4.45 ms` vs FEX `2.55 ms`, Box64EC `2.35 ms`, exact CRC); `app_aes128_hw` runs hardware AES-NI (`17.89 ms` vs FEX `23.62 ms`, Box64EC `32.54 ms`, Native `15.03 ms`, exact CRC); `gfx3d_api_probe.exe` D3DCompiler HLSL compiles 10/10 shaders bit-identically (`76.24 ms` vs Native `77.00 ms`, FEX `100.85 ms`, Box64EC `83.81 ms`).
  - `feat/hex-rune-v2-perf` (`4fc67be`): **16/17** workloads exact CRC match (`app_aes128_hw` skips with `aes_hw=0` because AES-NI is not in this branch); `isa_sse42_bmi2.exe` passes (`23.95 ms`, faster than Box64EC `24.85 ms`, exact CRC); `isa_avx2_fma3.exe` **fails** (`exit 29`); `gfx3d_api_probe.exe` passes 10/10 bit-identically.
- **Where HEX leads FEX-TSO1**: `x87_legacy_fp` (`6.94 ms` compat-perf / `11.50 ms` rune-v2-perf vs FEX `50.42 ms`), `mem_stream_unaligned` (`5.74 ms` compat-perf vs FEX `25.68 ms`), `jit_footprint` (`20.70–21.42 ms` vs FEX `33.51–33.61 ms`), `app_aes128_hw` (`17.89 ms` compat-perf vs FEX `23.62 ms`), `app_lz4_compress` (`58.45 ms` rune-v2-perf vs FEX `75.84 ms`), `fp32_scalar_nbody` & `fp64_scalar_matmul` on `feat/hex-compat-perf` (`96.12 ms` / `4.58 ms` vs FEX `122.43 ms` / `6.80 ms`), and `mt_lock_contention` / `mt_parallel_compute`.
- **Where FEX-TSO1, Box64EC, or Native remain faster**: `app_3d_rasterizer` (`103.08–111.02 ms` HEX vs `79.64 ms` FEX and `31.98 ms` Native, dominated by x86-64 SSE2 `floorf` calls crossing the ARM64EC boundary), `fp32_simd_raytrace` (`5.45–7.28 ms` HEX vs `4.25–4.43 ms` FEX and `1.73 ms` Native), `int_simd_image` (`495.8–498.8 ms` HEX vs `474.5–475.1 ms` FEX), `app_chacha20` vs Box64EC (`31.4 ms` HEX vs `27.8–27.9 ms` Box64EC), and `isa_sse42_bmi2` / `isa_avx2_fma3` vs FEX.

**Additional measurement caveats**:
- **Warm Grimoire v2 caching**: On `hex-v2` iteration 1 of OpenTTD runs, the 20-tick leg compiles cold and populates the on-disk Grimoire v2 cache, while the 100k-tick leg and iterations 2–3 run warm. The reported medians come from warm/warm iterations 2–3, not the cold-short/warm-long skew in iteration 1.
- **Single handset**: All recent physical data is from one non-LSE2 handset (Pixel 7 Pro / Tensor G2). Committed Snapdragon 8 Gen 3 (`galaxy-z-fold6`) data in TRIWIZARD (`fold6-live1.jsonl`) is still from pre-optimisation commit `a2814c9` and has not yet been re-measured.

## Areas where experienced contributors would help

- **Reconciling the two experimental branches**: Combining `feat/hex-compat-perf`'s ISA coverage (`PCMPSTR`, AES-NI, `PCLMULQDQ`, `MOVBE`, AVX2 fixes, non-YMM `CPUID`) with `feat/hex-rune-v2-perf`'s `publish_inner` concurrency fix, speculative FP windows, trace-local `xmm14`/`xmm15` remapping, and streaming `grimoire_v2` flush, while gating `CPUID` by active engine so `HEX_ENGINE=stage3a` never advertises unsupported instructions.
- **Real-world Windows game & Wine compatibility**: Exercising Direct3D/DXVK/VKD3D titles, Windows thread-pool / COM / RPC workloads, and diagnosing ARM64EC/SEH/Wine boundary edge cases.
- **Extended `CONTEXT` / AVX plumbing**: Coordinating YMM high-half save/restore across Wine ARM64EC transitions and exception dispatch so `CPUID` can safely expose AVX/AVX2/FMA3.
- **ARM64EC call-boundary overhead & JIT code quality**: Reducing transition cost on hot CRT/Win32 calls (visible in `app_3d_rasterizer` `floorf`), loop-aware register allocation across CFG blocks, and polymorphic inline indirect-call caches.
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
