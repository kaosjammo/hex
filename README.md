# HEX

HEX is an experimental x86-64 → AArch64 dynamic binary translator packaged as a Windows ARM64EC PE32+ DLL (`hex.dll`) for [Hangover Wine](https://github.com/AndreRH/hangover) (`HODLL64=hex.dll`).

It is written from scratch in Rust (`no_std` + `alloc` runtime) and AArch64 assembly, without reusing code from FEX-Emu or Box64. The project's goal is to explore lean direct-to-AArch64 translation, hardware-assisted x86-TSO ordering, persistent trace caching, and strict differential verification for running Windows x86-64 binaries on ARM64 Linux and Android devices.

## Architecture

HEX is organised as a Rust workspace of eight crates plus ARM64EC assembly trampolines. Each component keeps its thematic project name:

| Component | Crate | Role |
|---|---|---|
| **State** | [`crates/hex-state`](crates/hex-state) | Shared `GuestState` layout (GPRs, lazy EFLAGS, XMM/YMM, x87, MXCSR), lazy flag reconstruction, and ARM64EC `CONTEXT` mapping. |
| **SPELL** | [`crates/hex-spell`](crates/hex-spell) | Baseline single-block translator and low-level AArch64 instruction encoder (`A64`). |
| **CHARM** | [`crates/hex-charm`](crates/hex-charm) | Optimising JIT backend: RUNE v2 direct A64 lowering, multi-block CFG/trace fusion, leaf `CALL` inlining, global lazy flags, dead-flag analysis, hardware TSO lowering, and the zero-allocation `V2Scratch` compiler arena (plus legacy Stage 3A IR path). |
| **WARD** | [`crates/hex-ward`](crates/hex-ward) | RWX JIT code-cache slab allocator, direct-branch patch tracking, and bounded-memory slab reclamation (`HEX_CODE_CACHE_MB`). |
| **CURSE** | [`crates/hex-curse`](crates/hex-curse) | Translation directory, self-modifying-code (SMC) page/range invalidation, and precise fault-PC / `FlagRecipe` recovery metadata for SEH and C++ exceptions. |
| **MAGIC** | [`crates/hex-magic`](crates/hex-magic) | Offline PE `.text`/`.pdata` instruction profiler and Grimoire pack tooling. |
| **RUNE** | [`crates/hex-rune`](crates/hex-rune) | `no_std` ARM64EC DLL runtime (`hex.dll`), CHPE v2 metadata and Wine ABI trampolines, inline ARM64EC call bridge, `NtQueryVirtualMemory` read-only page cache, VEH unaligned-TSO self-healer (`tso_guard`), and **Grimoire v2** (`HEXGRIM2`) persistent on-disk trace cache. |
| **OMEN** | [`crates/hex-omen`](crates/hex-omen) | Differential verification suite comparing translated AArch64 execution (under `qemu-aarch64`) against native host x86-64 execution, plus `llvm-objdump` static encoding verification. |

### Execution pipeline (RUNE v2)

1. **Wine entry**: Hangover Wine loads `hex.dll` via `HODLL64=hex.dll`, verifies its CHPE v2 header and 20 ARM64EC exports, and enters guest code through `BeginSimulation` / `DispatchJump` / `ExitToX64`.
2. **Lookup & Grimoire v2**: RUNE checks the thread-local L1 cache and CURSE directory. On a warm miss, it checks the memory-mapped Grimoire v2 cache before invoking the JIT.
3. **Direct A64 compilation**: CHARM decodes x86-64 instructions (`iced-x86`) into a linear/CFG trace (with small read-only leaf call inlining) inside a reusable per-thread `V2Scratch` arena and emits AArch64 directly into a WARD slab.
4. **Lazy flags & hardware TSO**: Arithmetic/logic operations keep flags in AArch64 `NZCV` or deferred lazy-flag slots, eliding dead writes and materialising full x86 `EFLAGS` only on consumers or faults. Ordered memory accesses use `LDAPR`/`STLR` (or Armv8.4-A `FEAT_LRCPC2` `LDAPUR`/`STLUR` when `LSE2 + LRCPC` are detected), with barrier elision for verified read-only pages (`.rdata`/`.text`) and thread-private stack ops (`PUSH`/`POP`/`CALL`/`RET`). On non-LSE2 CPUs, a first-chance Vectored Exception Handler (`tso_guard`) patches faulting unaligned ordered sites in place to an aligned fallback.
5. **Chaining & inline EC transitions**: Direct branches patch in place across WARD slabs; indirect branches probe a fast inline L1 table; calls into native ARM64EC Wine DLLs execute through an inline trampoline and fast `RetToEntryThunk` without round-tripping through Rust.

### Runtime environment controls

| Variable | Default | Purpose |
|---|---|---|
| `HEX_ENGINE` | `v2` | Selects backend (`v2`, `stage3a`, or `spell`). |
| `HEX_CACHE` | `1` | Enables/disables the Grimoire v2 persistent trace cache (`0` to disable). |
| `HEX_CACHE_DIR` | `%TEMP%` | Directory for `.grimoire` cache files when `HEX_CACHE=1`. |
| `HEX_CODE_CACHE_MB` | `64` | WARD JIT slab budget in MiB before reclamation. |
| `HEX_PROFILE` | `0` | Enables per-phase `CNTVCT_EL0` instrumentation (`1` adds overhead; diagnostic only). |

## Current capabilities

- **ARM64EC ABI & Windows runtime**: Validated PE32+ AMD64 disk header, CHPE v2 metadata, 18 redirects, 20 exports, zero forbidden ARM64EC registers (`x13`, `x14`, `x23`, `x24`, `v16`–`v31`), only `ntdll.dll` imported. Supports SEH fault recovery (`ResetToConsistentState` restoring all GPRs, 128-bit XMMs, and precise EFLAGS), C++ exception unwinding, multithreaded atomic execution, and single-byte SMC invalidation.
- **x86-64 ISA coverage**: Baseline x86-64 integer/bit/shift/string/`LOCK` atomics, x87, MMX, SSE/SSE2, plus direct RUNE v2 lowering for BMI1/BMI2, SSSE3, SSE4.1/4.2 (including hardware `CRC32C`), and AVX/AVX2/FMA3. OMEN covers 408 decoded mnemonics.
- **Hardware x86-TSO**: Full x86-TSO ordering is enabled by default using `LDAPR`/`STLR` (and `LDAPUR`/`STLUR` on `FEAT_LRCPC2` silicon) plus VEH unaligned-access self-healing on non-LSE2 CPUs.

## Current limitations

- **Conservative `CPUID` / Windows feature mask**: Even though RUNE v2 directly lowers SSE4.1/4.2, BMI1/2, and AVX/AVX2/FMA3 instructions, [`crates/hex-rune/src/cpu.rs`](crates/hex-rune/src/cpu.rs) intentionally advertises only baseline x86-64 + SSE2 + CX16 + RDTSCP (`AVX` and `XSAVE` bits remain off). Advertising AVX safely requires plumbing extended YMM high-half state through Wine's ARM64EC `CONTEXT` and exception paths. Binaries that dispatch at runtime via `CPUID` will currently execute their SSE2 code paths.
- **64-bit x86-64 only**: No 32-bit x86 / WOW64 translation support.
- **Limited application qualification**: End-to-end Windows testing currently covers the 7-test Win64 bridge suite, synthetic micro/CPU benchmarks, and OpenTTD 16.0 (headless deterministic simulation and Win32 GDI frame capture). Complex 3D Windows games (Direct3D/DXVK/VKD3D, anti-cheat, heavy lock contention, exotic NT/Wine edge cases) have not yet been tested.
- **Fixed-base Grimoire v2 cache**: Cached traces are keyed on image identity and virtual address; ASLR rebasing falls back to runtime JIT compilation instead of relocating cached blocks.
- **Memory footprint**: On the Pixel 7 Pro OpenTTD 100k-tick workload, HEX v2 total process-tree PSS is 218.8 MiB vs 185.0 MiB for FEX (driven primarily by metadata slabs and Grimoire v2 mappings).
- **Target environment**: Tested on Linux x86-64 (via `qemu-aarch64` for automated verification) and unrooted Android ARM64 devices under Hangover Wine 12.0-rc3. Native Windows-on-ARM (`xtajit64.dll` replacement) has not been tested.

## Reproducible setup and build

All host toolchains and test inputs are pinned by SHA-256 in [`scripts/toolchain.lock`](scripts/toolchain.lock) and installed locally into `.toolchain/` and `.cache/` (nothing touches system directories).

### Prerequisites (Linux x86-64 host)

- `bash`, `curl`, `tar`, `xz`, `unzip`, `dpkg-deb` (or `bsdtar`), `python3`, `git`
- Rust stable toolchain (edition 2024)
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

# 3. Build and verify target/hex-dll/hex.dll (runs PE/CHPE/forbidden-register checks)
./scripts/build-dll.sh

# 4. Run end-to-end Win64 hello.exe smoke test under Hangover Wine + hex.dll
./scripts/smoke.sh
```

## Testing methodology

```bash
source scripts/env.sh

# 1. Workspace unit tests (51 tests across all crates)
cargo test --workspace --locked

# 2. Differential ISA oracle + llvm-objdump disassembly check
#    (33,812 baseline/random cases + 292 BMI/SSE4/AVX2/FMA3 cases, 408 mnemonics)
./scripts/verify-omen.sh

# 3. Rebuild hex.dll and run the 7-test Win64 integration bridge
#    (SEH 12-fault recovery, read-only XADD fault, 1-byte SMC flush, hello.exe,
#     synthetic EC adjustor forwarding, 4-thread 20k atomics, 16 C++ throws)
./scripts/build-dll.sh
HEX_ENGINE=v2 crates/hex-rune/tests/bridge.sh
```

Additional stress and OpenTTD checks are documented in [`docs/openttd-stage2.md`](docs/openttd-stage2.md) and [`crates/hex-rune/tests/mem_stress.sh`](crates/hex-rune/tests/mem_stress.sh).

## Bare-metal Android benchmark evidence

Physical Android benchmarking is maintained in the companion repository [**TRIWIZARD**](https://github.com/kaosjammo/triwizard). Every number below comes directly from committed raw JSONL logs and HTML reports in TRIWIZARD.

### Pixel 7 Pro (`pixel-7-pro`, Tensor G2 / GS201, Android 17)

- **Workload**: OpenTTD 16.0 Win64 (`90c82ddd0136`, paired native ARM64 `65a9ca9aeb01`), `busy-network.sav`, 100,000 − 20 = 99,980 paired ticks, `android-direct` Hangover Wine 12.0-rc3 (`b51c9870768e`), warm prefixes, shuffled order, full byte-identical canonical save verification (`2195e19eb756b5693f5fabec7e5c719d42e50daff0e7e9342cfd2f03aab02a7e`).
- **Latest committed run**: [`pixel7pro-forensics-2.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-2.jsonl) ([HTML report](https://github.com/kaosjammo/triwizard/blob/main/reports/pixel7pro-forensics-2.html)), 3 iterations per engine, HEX commit `811c952` (`hex.dll` SHA-256 `c7c5102eaa43`).
- **Earlier baseline**: [`pixel7pro-forensics-1.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-1.jsonl) ([HTML report](https://github.com/kaosjammo/triwizard/blob/main/reports/pixel7pro-forensics-1.html)), 5 iterations per engine, HEX commit `a2814c9` (`hex.dll` SHA-256 `6af6914193b6`).

| Engine | Config / Binary SHA-256 prefix | Median 100k Wall | Median Paired Delta | Median Throughput | vs FEX (TSO=1) | vs Native | Retired Insns (100k − 20t)* | Total PSS (100k) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Native ARM64 | `openttd-16.0-windows-arm64` (`65a9ca9aeb01`) | 4.402 s | 2.586 s | 38,656 ticks/s | 184.3% | 100.0% | 15.01B | 159.0 MiB |
| FEX (TSO=0) | `libarm64ecfex.dll` (`c374dbee9a58`), `FEX_TSOENABLED=0` | 6.862 s | 4.566 s | 21,899 ticks/s | 104.4% | 56.7% | 32.16B | 185.0 MiB |
| **HEX v2 (TSO=1, `811c952`)** | `hex.dll` (`c7c5102eaa43`), full TSO, Grimoire v2 | **6.712 s** | **4.699 s** | **21,279 ticks/s** | **101.4%** | **55.0%** | **30.44B** | **218.8 MiB** |
| FEX (TSO=1) | `libarm64ecfex.dll` (`c374dbee9a58`), `FEX_TSOENABLED=1` | 7.261 s | 4.766 s | 20,980 ticks/s | 100.0% | 54.3% | 35.81B | 185.0 MiB |
| Box64EC | `box64ec.dll` (`16efb02c7c16`) | 7.809 s | 5.496 s | 18,190 ticks/s | 86.7% | 47.1% | 36.24B | 268.6 MiB |
| HEX Stage 3A (`811c952`) | `hex.dll` (`c7c5102eaa43`), `HEX_ENGINE=stage3a` | 65.518 s | 60.025 s | 1,666 ticks/s | 7.9% | 4.3% | 311.89B | 202.7 MiB |
| *HEX v2 baseline (`a2814c9`, ref)* | `hex.dll` (`6af6914193b6`, `pixel7pro-forensics-1`) | *63.694 s* | *56.422 s* | *1,772 ticks/s* | *9.1%* | *4.6%* | *—* | *—* |

*\*Retired user-mode instructions (`instructions:u`) from un-multiplexed 3-event `simpleperf stat` batch 3 (`cpu-cycles:u,instructions:u,stalled-cycles-backend:u`), paired 100k − 20 tick delta.*

**Important measurement caveats**:
- **Warm Grimoire v2 caching**: On `hex-v2` iteration 1, the 20-tick leg compiled cold (`3.111 s`, 32,476 compiles) and populated the Grimoire v2 cache; the 100k-tick leg (`6.861 s`, 51,721 Grimoire hits) and iterations 2–3 (`1.998 s`/`2.013 s` short, `6.708 s`/`6.712 s` long, ~55k Grimoire hits) ran warm. The reported median paired delta (`4.699 s`, 21,279 ticks/s) is from warm/warm iteration 3 (not inflated by the cold-short/warm-long skew in iteration 1).
- **Single workload & single device**: These numbers cover one CPU-bound deterministic simulation workload on one non-LSE2 handset (Tensor G2, 3 iterations). They do not generalise to 3D games, cold-start workloads, or other ARM64 microarchitectures. Committed Snapdragon 8 Gen 3 (`galaxy-z-fold6`) data in TRIWIZARD (`fold6-live1.jsonl`) is still from pre-optimization commit `a2814c9` and has not yet been re-measured on `811c952`.

## Areas where experienced contributors would help

- **Real-world Windows game & Wine compatibility**: Exercising Direct3D/DXVK/VKD3D titles, Windows thread-pool / COM / RPC workloads, and diagnosing ARM64EC/SEH/Wine boundary edge cases.
- **Extended `CONTEXT` / AVX plumbing**: Coordinating YMM high-half save/restore across Wine ARM64EC transitions and exception dispatch so `CPUID` can safely expose SSE4.2, BMI1/2, and AVX/AVX2.
- **JIT code quality & memory footprint**: Loop-aware register allocation across CFG blocks, smarter indirect-branch/vtable caching, and trimming metadata/Grimoire PSS overhead (currently ~34 MiB above FEX on OpenTTD).
- **ASLR-independent Grimoire v2 caches**: Relocatable trace caches so warm cache hits survive image rebasing across processes.
- **Broader silicon & OS coverage**: Testing on LSE2 + `FEAT_LRCPC2` hardware (Snapdragon 8 Gen 3 / 8 Elite, Cortex-X4/X925), native Windows-on-ARM, and evaluating 32-bit WOW64 feasibility.

## Additional documentation

- [`docs/arm64ec-abi.md`](docs/arm64ec-abi.md) — ARM64EC PE/CHPE v2 ABI notes and register contract.
- [`docs/openttd-stage2.md`](docs/openttd-stage2.md) — OpenTTD 16.0 Win64 setup, GDI frame capture, and verification steps.
- [`docs/openttd-profile.md`](docs/openttd-profile.md) — Static PE `.text`/`.pdata` opcode frequency scan for OpenTTD 16.0.
- [`docs/stage3-ablation.md`](docs/stage3-ablation.md) & [`docs/rune-v2-prototype.md`](docs/rune-v2-prototype.md) — Earlier QEMU-hosted ablation history.
- [`crates/hex-omen/README.md`](crates/hex-omen/README.md) — OMEN differential test runner details.

## AI-assisted development

HEX and TRIWIZARD were built using AI-assisted software development workflows directed, reviewed, and iterated by the maintainer. All architectural decisions, instruction lowerings, and runtime changes are validated against deterministic automated checks: the OMEN differential oracle against native x86-64 hardware, static PE/CHPE and disassembly verification, the Win64 SEH/SMC/concurrency bridge suite, and byte-identical simulation checks on physical Android devices.

## License

MIT — see [`LICENSE`](LICENSE).
