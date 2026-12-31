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
| `HEX_ENGINE` | `v2` | Selects backend (`v2`, `stage3a`, or `spell`). |
| `HEX_CACHE` | `1` | Enables/disables the Grimoire v2 persistent trace cache (`0` to disable). |
| `HEX_CACHE_DIR` | `%TEMP%` | Directory for `.grimoire` cache files when `HEX_CACHE=1`. |
| `HEX_CODE_CACHE_MB` | `64` | WARD JIT slab budget in MiB before reclamation. |
| `HEX_PROFILE` | `0` | Enables per-phase `CNTVCT_EL0` instrumentation (`1` adds overhead; diagnostic only). |

## Current capabilities

- **ARM64EC ABI & Windows runtime**: Validated PE32+ AMD64 disk header, CHPE v2 metadata, 18 redirects, 20 exports, zero forbidden ARM64EC registers (`x13`, `x14`, `x23`, `x24`, `v16`–`v31`), only `ntdll.dll` imported. Supports SEH fault recovery (`ResetToConsistentState` restoring all GPRs, 128-bit XMMs, and precise EFLAGS), C++ exception unwinding, multithreaded atomic execution, and single-byte SMC invalidation.
- **x86-64 ISA coverage** includes baseline x86-64 integer/bit/shift/string/`LOCK` atomics, x87, MMX, SSE/SSE2, plus direct RUNE v2 lowering for BMI1/BMI2, SSSE3, SSE4.1/4.2 (including hardware `CRC32C`), and AVX/AVX2/FMA3. The [OMEN run](docs/adaptive-x87/rev87/host-checks.txt) covered 557 decoded mnemonics.
- **Hardware x86-TSO**: Full x86-TSO ordering is enabled by default using `LDAPR`/`STLR` (and `LDAPUR`/`STLUR` on `FEAT_LRCPC2` silicon) plus VEH unaligned-access self-healing on non-LSE2 CPUs.

## Current limitations

- **Experimental x87 in RUNE v2**. The translator retains binary80 register values and checks the control word before using hardware shortcuts. [Native comparisons and Pixel measurements](docs/adaptive-x87.md) identify the tested processor profile, performance limits and remaining compatibility gaps.
- **Conservative `CPUID` / Windows feature mask**: Even though RUNE v2 directly lowers SSE4.1/4.2, BMI1/2, and AVX/AVX2/FMA3 instructions, [`crates/hex-rune/src/cpu.rs`](crates/hex-rune/src/cpu.rs) intentionally advertises only baseline x86-64 + SSE2 + CX16 + RDTSCP (`AVX` and `XSAVE` bits remain off). Advertising AVX safely requires plumbing extended YMM high-half state through Wine's ARM64EC `CONTEXT` and exception paths. Binaries that dispatch at runtime via `CPUID` will currently execute their SSE2 code paths.
- **64-bit x86-64 only**: No 32-bit x86 / WOW64 translation support.
- **Limited application qualification**: End-to-end Windows testing currently covers the 7-test Win64 bridge suite, synthetic micro/CPU benchmarks, and OpenTTD 16.0 (headless deterministic simulation and Win32 GDI frame capture). Complex 3D Windows games (Direct3D/DXVK/VKD3D, anti-cheat, heavy lock contention, exotic NT/Wine edge cases) have not yet been tested.
- **Fixed-base Grimoire v2 cache**: Cached traces are keyed on image identity and virtual address; ASLR rebasing falls back to runtime JIT compilation instead of relocating cached blocks.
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
- **Latest committed run (`pixel7pro-forensics-3`)**: [`pixel7pro-forensics-3.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-3.jsonl) ([HTML report](https://github.com/kaosjammo/triwizard/blob/main/reports/pixel7pro-forensics-3.html)), 3 iterations per engine, HEX commit `c185885` (`hex.dll` SHA-256 `073f654b2e10`).
- **Earlier milestones**: [`pixel7pro-forensics-2.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-2.jsonl) (HEX `811c952`, `c7c5102eaa43`, 3 iterations) and [`pixel7pro-forensics-1.jsonl`](https://github.com/kaosjammo/triwizard/blob/main/results/pixel7pro-forensics-1.jsonl) (HEX `a2814c9`, `6af6914193b6`, 5 iterations).

| Engine | Config / Binary SHA-256 prefix | Median 100k Wall | Median Paired Delta | Median Throughput | vs FEX (TSO=1) | vs Native | Cycles (100k − 20t)* | Retired Insns (100k − 20t)* | Total PSS (100k) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Native ARM64 | `openttd-16.0-windows-arm64` (`65a9ca9aeb01`) | 4.289 s | 2.482 s | 40,283 ticks/s | 193.5% | 100.0% | 7.29B | 15.00B | 157.8 MiB |
| **HEX v2 (TSO=1, `c185885`)** | `hex.dll` (`073f654b2e10`), full TSO, Grimoire v2 | **6.375 s** | **4.089 s** | **24,452 ticks/s** | **117.5%** | **60.7%** | **12.17B** | **30.66B** | **180.3 MiB** |
| FEX (TSO=0) | `libarm64ecfex.dll` (`c374dbee9a58`), `FEX_TSOENABLED=0` | 6.754 s | 4.483 s | 22,304 ticks/s | 107.2% | 55.4% | 13.37B | 32.19B | 182.9 MiB |
| FEX (TSO=1) | `libarm64ecfex.dll` (`c374dbee9a58`), `FEX_TSOENABLED=1` | 7.207 s | 4.803 s | 20,815 ticks/s | 100.0% | 51.7% | 14.18B | 35.83B | 183.9 MiB |
| Box64EC | `box64ec.dll` (`16efb02c7c16`) | 7.685 s | 5.361 s | 18,650 ticks/s | 89.6% | 46.3% | 15.40B | 36.20B | 266.7 MiB |
| HEX Stage 3A (`c185885`) | `hex.dll` (`073f654b2e10`), `HEX_ENGINE=stage3a` | 66.906 s | 60.310 s | 1,658 ticks/s | 8.0% | 4.1% | 171.93B | 313.46B | 188.5 MiB |
| *HEX v2 (`811c952`, `forensics-2`)* | `hex.dll` (`c7c5102eaa43`, ref) | *6.712 s* | *4.699 s* | *21,279 ticks/s* | *101.4%* | *55.0%* | *13.14B* | *30.44B* | *219.0 MiB* |
| *HEX v2 (`a2814c9`, `forensics-1`)* | `hex.dll` (`6af6914193b6`, ref) | *63.694 s* | *56.422 s* | *1,772 ticks/s* | *9.1%* | *4.6%* | *—* | *—* | *—* |

*\*User-mode cycles (`cpu-cycles:u`) and retired instructions (`instructions:u`) from un-multiplexed 3-event `simpleperf stat` batch 3 (`cpu-cycles:u,instructions:u,stalled-cycles-backend:u`), paired 100k − 20 tick delta.*

**Important measurement caveats**:
- **Warm Grimoire v2 caching**: On `hex-v2` iteration 1, the 20-tick leg compiled cold (`3.091 s`, 19,826 compiles) and populated the Grimoire v2 cache; the 100k-tick leg (`6.498 s`, 18,877 Grimoire hits) and iterations 2–3 (`2.145 s`/`2.274 s` short, `6.375 s`/`6.363 s` long, ~20.2k Grimoire hits) ran warm. The reported median paired delta (`4.089 s`, 24,452 ticks/s) is from warm/warm iteration 3 (and warm/warm iteration 2 measured `4.230 s`, 23,636 ticks/s), not the cold-short/warm-long skew in iteration 1.
- **Single workload & single device**: These numbers cover one CPU-bound deterministic simulation workload on one non-LSE2 handset (Tensor G2, 3 iterations). They do not generalise to 3D games, cold-start workloads, or other ARM64 microarchitectures. Committed Snapdragon 8 Gen 3 (`galaxy-z-fold6`) data in TRIWIZARD (`fold6-live1.jsonl`) is still from pre-optimisation commit `a2814c9` and has not yet been re-measured on `c185885`.

## Areas where experienced contributors would help

- **Real-world Windows game & Wine compatibility**: Exercising Direct3D/DXVK/VKD3D titles, Windows thread-pool / COM / RPC workloads, and diagnosing ARM64EC/SEH/Wine boundary edge cases.
- **Extended `CONTEXT` / AVX plumbing**: Coordinating YMM high-half save/restore across Wine ARM64EC transitions and exception dispatch so `CPUID` can safely expose SSE4.2, BMI1/2, and AVX/AVX2.
- **JIT code quality & indirect-call caching**: Loop-aware register allocation across CFG blocks, polymorphic/monomorphic inline virtual-call caches, and reducing remaining non-TSO instruction overhead vs native ARM64.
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
