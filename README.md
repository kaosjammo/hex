# HEX

> **Experimental status:** HEX is an early-stage, experimental research prototype — not a production replacement for FEX-Emu or Box64. It targets 64-bit Win64 (`x86-64`) binaries only and has not yet been qualified on hardware-accelerated Direct3D/Vulkan games (Mali-G710 Vulkan ICD bridging is tracked separately). Preserved experimental branches (`feat/hex-compat-perf`, `feat/hex-rune-v2-perf`, `feat/hex-jit-wave7`, `feat/hex-pic-wave7`, `feat/hex-jit-wave8`, `feat/hex-jit-wave9`, `feat/hex-runtime-wave9`, `feat/hex-adaptive-x87-v030`, `feat/hex-fp-simd-wave10`, `feat/hex-pss-wave10`, `feat/hex-jit-wave10`, and `research/adaptive-x87`) remain preserved independently alongside unified `main` (`v0.5.1`).

HEX is an x86-64 → AArch64 dynamic binary translator packaged as a Windows ARM64EC PE32+ DLL (`hex.dll`) for [Hangover Wine](https://github.com/AndreRH/hangover) (`HODLL64=hex.dll`).

It is written from scratch in Rust (`no_std` + `alloc` runtime) and AArch64 assembly, without reusing code from FEX-Emu or Box64. The project's goal is to explore lean direct-to-AArch64 translation, hardware-assisted x86-TSO ordering, persistent trace caching, and strict differential verification for running Windows x86-64 binaries on ARM64 Linux and Android devices.

## Repository branches

To preserve independent engineering tracks cleanly for technical review, unified `main` (`v0.5.1`) sits alongside preserved experimental branches:

| Branch | Tip / Role | Key differences | Verified host gates | Known branch-specific caveats |
|---|---|---|---|---|
| **`main` (`v0.5.1`)** | **Unified RUNE v2 release (Waves 2–10 + Adaptive x87 + Real-World P0 Compat)** | Builds on `v0.5.0` (`CODEGEN_REV = 91`) with real-world Win64 P0 compatibility fixes (`2098590`/`5a70725`): AVX `xmm13..15` scratch-aliasing fix (`Vpmaddwd`/`Vpack*`), missing SSSE3/SSE4.1/AVX/MMX/Movnt opcodes (including `PMADDUBSW`, `PSIGNW` spilled `xmm14`, MMX `PSHUFB`/`PMULHRSW`, `PHMINPOSUW`/`VPHMINPOSUW` for `libx264`), trace leaf-inlining block-exit/RSP/deopt soundness (`try_decode_leaf`, `leaf_entry_push` `EaCache` + `aligned16` invalidation), nested ARM64EC fast-return invalidation (`trampolines.S`), oversize `REVOKE_STUB` tracking (`Slab.has_revoke`), and alignment-fault suppression guards across `liveness.rs` and `ro_safe` — alongside all Wave 10 JIT/FP-SIMD/PSS improvements (`v0.5.0`). | 6/6 gates via `./scripts/verify-all.sh`: 82 ARM64EC COFF objects (0 forbidden regs, 20 exports); 170 workspace tests (96 `hex-charm`, 16 `hex-ward`); OMEN **192,895** cases across **739 mnemonics** (0 mismatches); Win64 `v2` & `stage3a` bridges; `mem_stress.sh` | Single-handset physical verification (`pixel-7-pro`); Mali-G710 Vulkan ICD bridging for live hardware GPU rendering/compute tracked separately; 64-bit Win64 only. |
| **`feat/hex-jit-wave10`** | Preserved Wave 10 JIT track (`5f1a879`) | Native 8/16/32/64-bit `FEAT_LSE` atomics, `RoSwitchTable`, `rsp_pub_escaped`, non-faulting NOPs, loop-invariant `EA` reuse, hardened Pass 1/2 `[rsp]` liveness. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Consolidated into `main` (`v0.5.0`). |
| **`feat/hex-fp-simd-wave10`** | Preserved Wave 10 FP/SIMD track (`37b3b6e`) | Exact XMM lane liveness, spilled-XMM `v14` cache, all-256 `SHUFPS`/`PSHUFD`, 4-cycle `MOVMSKPS+TEST+JE`, indexed NEON `FMUL`, `CVTTSS2SI` zero-branch fix. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Consolidated into `main` (`v0.5.0`). |
| **`feat/hex-pss-wave10`** | Preserved Wave 10 PSS track (`bebd764`) | Coalesced 1 MiB `LargeArenaPool`, `16..=4096 B` slab classes, alt-entry `PageNode` elimination, 64B `PicEntry`, non-blocking `grimoire_v2` trim. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Consolidated into `main` (`v0.5.0`). |
| **`feat/hex-adaptive-x87-v030`** | Preserved Adaptive x87 port (`9087731`) | Clean-room binary80 x87, `fploop.rs`, `scaled.rs`, `continuation.rs` ported onto `v0.3.0`. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Consolidated into `main` (`v0.4.0` / `v0.5.0`). |
| **`feat/hex-jit-wave9`** | Preserved Wave 8–9 JIT track (`2e9fe0c`) | `InsnMeta` + `LiveScratch`, Wave 2 silicon-cleared peepholes, MT `EaCache`/`BaseIdxDisp`/div-prep/`ras_checked_in`. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Consolidated into `main` (`v0.4.0` / `v0.5.0`). |
| **`feat/hex-runtime-wave9`** | Preserved Wave 9 runtime track (`4319d4a`) | `RoSpanCache` seqlock + `fence(SeqCst)`, `#hex_v2_fast_qpc`, full-body static MSVC CRT stubs. | 6/6 `./scripts/verify-all.sh` gates (independently approved) | Consolidated into `main` (`v0.4.0` / `v0.5.0`). |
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

- **Remaining gap vs Native ARM64**: HEX v2 `v0.5.0` holds OpenTTD retired ARM64 instructions at **`1.863×` Native** (`27.94B` vs `15.00B`, `−6.45%` vs `v0.3.0`) and cuts retired cycles to **`1.571×` Native** (`11.32B` vs `7.20B`, IPC `2.47`, `−7.26%` vs `v0.3.0`), reaching **60.8% of Native ARM64 throughput** (`24,722` vs `40,636 tps`, `116.2%` FEX-TSO1, `109.0%` FEX-TSO0, `138.3%` Box64EC) while collapsing `openttd.exe` `anon_rw_private` VMAs by **87.5%** (`320 → 40`, total `openttd.exe` VMAs `867 → 305`, `86.1 MiB` `openttd.exe` PSS / `180.2 MiB` 9-PID PSS) and lowering policy energy to **`39.69 GHz·s`** (`−10.8%` vs FEX-TSO1, `−15.8%` vs Box64EC). Across the 17-kernel 5-round sustained suite, `v0.5.0` reaches **`72.65%` of Native geomean** (`74.57%` with `HEX_CRT_INTRINSICS=0`; `1.590×` FEX-TSO1, `1.434×` Box64EC, `40.36 GHz·s`) with Wave 10 lifting `mt_lock_contention` **1.59×** (`106.6 → 67.2 ms`), `jit_footprint` **1.56×** (`26.1 → 16.7 ms`), `mt_parallel_compute` **1.22×** (`110.3%` Native), `app_3d_rasterizer` **1.20×** (`64.1 → 53.5 ms`), `fp32_simd_raytrace` **1.07×** (`3.25 → 3.03 ms`), and `branch_vtable_vm` **1.05×** (`54.0 → 51.5 ms`, ahead of FEX-TSO1). HEX does **not** beat Native ARM64 globally; remaining quantified gaps include: (1) `jit_footprint` (`18.2%` Native, dominated by one-shot JIT compile cost), `app_3d_rasterizer` (`57.3%` Native, ~2M ARM64EC `ucrtbase!floorf` transitions), and `fp32_simd_raytrace` (`57.7%` Native), (2) Tensor G2 BIG/MID EAS scheduling variance on short single-threaded kernels (`app_lz4_compress`, `app_json_sql_btree`, `fp32_scalar_nbody`), (3) OpenTTD residual transfer/addressing instruction inflation (`1.863×` insns), and (4) ARM64EC's 14-live-XMM ceiling (`v16..v31` forbidden). On the Android SELinux `PROT_EXEC` PE-duplication axis, companion `DroidDeck-HEX` `feat/noexec-shared-memfd` (`6ee3a9fd1`) was validated on physical Pixel 7 Pro (`Linux 6.1.157-android14-11`), cutting 8-process × 4 MiB image PSS from **`34,288 KiB → 5,808 KiB` (`−83.1%`, `5.90×` lower)** and `Private_Dirty` from **`33,792 KiB → 1,216 KiB` (`−96.4%`)** with `cow=1` verified.
- **64-bit x86-64 only**: No 32-bit x86 / WOW64 translation support.
- **Limited real-world Windows game qualification**: End-to-end Windows testing covers the Win64 bridge suite, 17 cross-ISA/real-world/software-3D C workloads, pinned real-world Win64 apps (**7-Zip 24.09**, **FFmpeg 9.1** H.264/HEVC/VP9 decode & `libx264` encode, **DXVK 3.2.1** init + HLSL 5.0 + 64-cycle SMC), and OpenTTD 16.0. Live hardware-accelerated Direct3D/DXVK/Vulkan GPU rendering (pending Mali-G710 Vulkan ICD bridging, tracked separately), anti-cheat, and complex launcher ecosystems have **not** yet been qualified.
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
1. `cargo test --workspace --locked` (170 unit & sustained tests across all crates)
2. `./scripts/verify-omen.sh` (192,895 differential cases across 739 mnemonics, 0 mismatches)
3. `./scripts/build-dll.sh` (82 ARM64EC COFF objects, 0 forbidden registers, 20 exports)
4. `HEX_ENGINE=v2 crates/hex-rune/tests/bridge.sh` (Win64 SEH/x87/fploop/AVX2/XSAVE/PIC/QPC/CRT/`HEX_JIT_MAP`/SMC/atomics/C++ bridge)
5. `HEX_ENGINE=stage3a crates/hex-rune/tests/bridge.sh` (legacy Stage 3A regression guard)
6. `crates/hex-rune/tests/mem_stress.sh` (WARD/CURSE slab & directory reclamation stress test)

Additional stress and OpenTTD checks are documented in [`docs/openttd-stage2.md`](docs/openttd-stage2.md).

## Bare-metal Android benchmark evidence

Physical Android benchmarking is maintained in the companion repository [**TRIWIZARD**](https://github.com/kaosjammo/triwizard). Every figure below comes directly from committed raw JSONL logs, HTML dashboards, or reproduced Pixel 7 Pro runs in TRIWIZARD.

### 1. OpenTTD 16.0 100k-tick simulation (`pixel-7-pro`, Tensor G2 / GS201, Android 17)

- **Workload**: OpenTTD 16.0 Win64 (`90c82ddd0136`, paired native ARM64 `65a9ca9aeb01`), `busy-network.sav`, 100,000 − 20 = 99,980 paired ticks, `android-direct` Hangover Wine 12.0-rc3 (`b51c9870768e`), warm prefixes, shuffled order, full byte-identical canonical save verification (`2195e19eb756b5693f5fabec7e5c719d42e50daff0e7e9342cfd2f03aab02a7e`).
- **Latest unified release (`v0.5.0`, committed full 6-engine forensics `pixel7pro-forensics-v050`)**: [`pixel7pro-forensics-v050.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-v050.jsonl) ([HTML report](https://github.com/kaosjammo/triwizard/blob/main/reports/pixel7pro-forensics-v050.html)), 3 shuffled warm iterations per engine, **0 forensics errors** across all 6 engines, **18/18 canonical saves** (`2195e19eb756`), HEX commit `c189e19` (`hex.dll` SHA-256 `586060577c43`).
- **Prior milestones**: `v0.3.0` [`pixel7pro-forensics-v030.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-v030.jsonl) (`eb9aaf4`), `v0.2.0` [`pixel7pro-forensics-unified-v2.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-unified-v2.jsonl) (`4cbeadc`), [`pixel7pro-forensics-3.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-3.jsonl) (`c185885`), [`pixel7pro-forensics-compat-perf.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-compat-perf.jsonl) (`8eee655`), and [`pixel7pro-forensics-rune-v2-perf.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-rune-v2-perf.jsonl) (`4fc67be`).

| Engine | Binary SHA-256 prefix | Median 100k Wall | Median Paired Δ | Throughput | vs FEX (TSO=1) | vs Native | Cycles (100k−20t)* | Insns (100k−20t)* | 9-PID PSS (`openttd` PSS) | `openttd` `anon_rw` VMAs | Peak BIG °C | Policy GHz·s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Native ARM64 | `65a9ca9aeb01` | 4.663 s | 2.460 s | 40,636 tps | 190.9% | 100.0% | 7.20B | 15.00B | 161.9 MiB (68.0 MiB) | 28 | 72 °C | 30.28 |
| **HEX v2 (`v0.5.0`, TSO=1)** | `586060577c43` | **6.748 s** | **4.044 s** | **24,722 tps** | **116.2%** | **60.8%** | **11.32B** | **27.94B** | **180.2 MiB (86.1 MiB)** | **40** | **75 °C** | **39.69** |
| FEX (TSO=0) | `c374dbee9a58` | 7.304 s | 4.406 s | 22,691 tps | 106.6% | 55.8% | 13.23B | 32.10B | 189.3 MiB (95.3 MiB) | 205 | 78 °C | 42.68 |
| FEX (TSO=1) | `c374dbee9a58` | 7.752 s | 4.698 s | 21,281 tps | 100.0% | 52.4% | 14.25B | 35.82B | 189.5 MiB (95.5 MiB) | 213 | 76 °C | 44.49 |
| Box64EC | `16efb02c7c16` | 8.256 s | 5.594 s | 17,874 tps | 84.0% | 44.0% | 15.43B | 36.16B | 273.4 MiB (179.3 MiB) | 51 | 77 °C | 47.12 |
| HEX Stage 3A (`v0.5.0`) | `586060577c43` | 68.108 s | 61.835 s | 1,617 tps | 7.6% | 4.0% | 175.91B | 325.39B | 198.3 MiB (104.4 MiB) | 37 | 82 °C | 337.92 |

*\*User-mode cycles (`cpu-cycles:u`) and retired instructions (`instructions:u`) from dedicated un-multiplexed 2-counter `simpleperf stat` batch 0 (`EXACT` across all 6 engines, IPC `2.47` for HEX v2), paired 100k − 20 tick delta. Policy `GHz·s` integrates Linux `cpufreq/stats/time_in_state` residency across all three clusters. Compared to `v0.3.0` (`eb9aaf4`), `v0.5.0` (`c189e19`) improved HEX v2 across all four axes on Pixel 7 Pro: throughput `24,120 → 24,722 tps`, retired instructions `29.87B → 27.94B` (`1.990× → 1.863×` Native, `−6.45%`), cycles `12.21B → 11.32B` (`1.695× → 1.571×` Native, `−7.26%`), `rwx_jit_slabs` PSS `7,328 → 6,900 KiB` (1 VMA), 9-PID PSS `181.4 → 180.2 MiB`, `openttd.exe` `anon_rw_private` VMAs `320` (`v0.4.0`) → **`40`** (`−87.5%`, total `openttd.exe` VMAs `867 → 305`), and policy energy `41.38 → 39.69 GHz·s` (`Thermal Status = 0` throughout).*

### 2. 17-Kernel Diverse Cross-Workload & 5-Round Sustained Thermal/Energy Suite

Full per-kernel results (including transparent `HEX_CRT_INTRINSICS=0` opt-out A/B numbers, `d3dcompiler_47.dll` 10/10 HLSL, SSE4.2/BMI2, and AVX2/FMA3 probes) are published in TRIWIZARD's [`docs/cross-workload-results.md`](https://github.com/kaosjammo/triwizard/blob/main/docs/cross-workload-results.md). On `v0.5.0` (`pixel-7-pro`, 5 rounds, 20 s cooldown): **17/17 bit-exact x86-64 CRCs**, **`72.65%` of Native ARM64 geomean** (**`74.57%`** with `HEX_CRT_INTRINSICS=0`; **`+5.1%` vs `v0.4.0`'s `69.14%`**, **`1.590×` FEX-TSO1**, **`1.434×` Box64EC**), **−3.5% R1→R5 drift** (`Thermal Status = 0`, peak BIG `41.0 °C` vs FEX `44.0 °C` / Box64EC `43.0 °C`), and **`40.36 GHz·s`** policy energy (**−12.2% vs FEX-TSO1 `45.97 GHz·s`**, **−13.9% vs Box64EC `46.89 GHz·s`**). Wave 10 highlights: `mt_lock_contention` **1.59×** (`106.6 → 67.2 ms`), `jit_footprint` **1.56×** (`26.1 → 16.7 ms`), `mt_parallel_compute` **1.22×** (`110.3%` Native), `app_3d_rasterizer` **1.20×** (`64.1 → 53.5 ms`), `fp32_simd_raytrace` **1.07×** (`3.25 → 3.03 ms`), `branch_vtable_vm` **1.05×** (`54.0 → 51.5 ms`, faster than FEX-TSO1), and `x87_legacy_fp` `3.87 ms` (`98.4%` Native, `13.03×` FEX-TSO1). Regressions/variance noted honestly: `app_lz4_compress` (`44.4 → 53.2 ms`; BIG-core R5 `42.3 ms`), `app_json_sql_btree` (`17.1 → 19.5 ms`; `nocrt` `16.7 ms`), and `fp32_scalar_nbody` (`71.6 → 81.5 ms`; BIG-core R2 `66.4 ms`) saw higher 5-round medians due to Tensor G2 BIG/MID EAS migration across short rounds.

### 3. Real-World Win64 Application & DXVK/Vulkan Qualification (`HEX v0.5.1`, `pixel-7-pro`)

Full reproducible scripts and per-engine logs are maintained in TRIWIZARD's [`docs/realworld-qualification.md`](https://github.com/kaosjammo/triwizard/blob/main/docs/realworld-qualification.md) (`TRIWIZARD v0.4.1`). On physical Pixel 7 Pro with `HEX v0.5.1` (`5a70725`, `hex.dll` SHA-256 `c8f7086737df`, `CODEGEN_REV = 91`, default `HEX_ENGINE=v2`, `HEX_V2_TRACE=1`, `HEX_V2_INLINE_IBC=1`, `HEX_CACHE=1`):

- **`hex_realworld_repro.exe all`**: **9/9 PASS** (up from 0/9 on `v0.4.0`).
- **FFmpeg 9.1**: **3/3 24/24 EXACT** on default CPUID (`7.47 / 7.49 / 7.32 s`, `rc=0`; up from 0/3 `rc=29`), **3/3 24/24 EXACT** on `-cpuflags avx2` (`7.21 / 7.21 / 7.28 s`, `rc=0`; resolving `v0.4.0` HEVC/VP9 silent corruption), and **`libx264` encode PASS** (`HEX_V2_TRACE=1` default, `7.86 s`, `45,315 B`, bit-identical MP4 SHA-256 `c53f8dd40403...` matching FEX-TSO1 `7.93 s` and Box64EC `7.90 s`; up from `rip=0x0`).
- **7-Zip 24.09 (`-md18`)**: **ST 5,656 MIPS** (75.0% Native `7,538`, ahead of FEX-TSO1 `5,501` and Box64EC `5,377`), **MT 13,224 MIPS** (65.6% Native `20,152`, vs FEX-TSO1 `14,419` and Box64EC `14,824`), with bit-identical normalized `.7z` archive SHA-256 (`fecfd13fa4a6...`) across all 4 engines.
- **DXVK 3.2.1 + `dxvk_d3d11_qual` (`HEX_V2_INLINE_IBC=1`)**: **PASS (`rc=0`)** — HLSL 5.0 5/5 (`14.70 ms` cold / `1.68 ms` warm), 64-cycle `VirtualProtect` SMC (`p50=16.20 us`, `p99=155.71 us`, faster than FEX-TSO1 `76.70/170.63 us` and Box64EC `26.60/1346.37 us`), and DXVK 3.2.1 init `35.87 ms` (`NO_GPU_ICD`; live Mali-G710 Vulkan ICD bridging is tracked separately).
- **17-kernel 5-round sustained regression check (`v0.5.1`)**: **17/17 bit-exact x86-64 CRCs**, **`74.36%` of Native geomean** (`+1.71 pp` vs `v0.5.0`'s `72.65%`), **`39.46 GHz·s`** policy energy (`−0.90 GHz·s` vs `v0.5.0`'s `40.36 GHz·s`), `Thermal Status = 0` — confirming zero performance or energy regression versus `v0.5.0`.

### 4. Documented Unsuccessful Experiments & Microarchitecture Traps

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
