# RUNE v2 persistent-register prototype

**28 December 2026 · Linux x86-64 · QEMU-hosted ARM64 · Hangover Wine 12.0-rc3**

**v2-full improved the microbenchmark by 17.23% over archived Stage 3A with TRACE. OpenTTD was effectively level.** The game took 34.129 s against 33.955 s (+0.51%, overlapping ranges), despite 91.37% fewer returns to Rust. Against archived Stage 2 the full configuration cut elapsed time by 64.89% on micro and 70.98% on OpenTTD. Direct chaining provided the largest incremental game gain. Persistence in isolation was slower than the Stage 2 reference.

[Dashboard](https://github.com/kaosjammo/triwizard/blob/main/reports/rune-v2-ablation.html) · [Trials](https://github.com/kaosjammo/triwizard/tree/main/results) · [Correctness output](rune-v2-gates.txt) · [Load probes](https://github.com/kaosjammo/triwizard/blob/main/results/rune-v2.probes.txt) · [Save comparison](https://github.com/kaosjammo/triwizard/blob/main/results/rune-v2-save-comparison.txt)

## Timed results

Warm-prefix median wall seconds with observed minimum and maximum in parentheses. Each Δ compares against the preceding v2 configuration using unrounded medians. A negative number means less time. The final three columns are OpenTTD medians. Peak RSS is the largest individual process high-water mark in MiB. Host / guest is the median ratio per launch, including repeated translations. See [equivalent guest ranges](#equivalent-guest-ranges) for the controlled code-density comparison. Dashes indicate unavailable or inapplicable data.

| Configuration | Micro s (range) | Δ | OpenTTD s (range) | Δ | JIT compiles | Peak MiB | Host / guest |
|---|---:|---:|---:|---:|---:|---:|---:|
| Stage 2 | 7.428 (7.219–7.543) | — | 117.607 (116.866–120.800) | — | 67,970 | 242.5 | — |
| Stage 3A + TRACE | 3.151 (3.107–3.212) | — | 33.955 (33.582–34.889) | — | 43,657 | 264.1 | 10.8113× |
| FEX | 2.552 (2.475–2.600) | — | 12.793 (12.525–12.956) | — | — | 284.1 | — |
| Box64EC | 2.633 (2.601–2.758) | — | 12.003 (11.909–12.647) | — | — | 296.5 | — |
| v2-persist | 7.834 (7.820–7.891) | — | 123.903 (122.686–130.015) | — | 68,218 | 266.3 | 12.2026× |
| v2-chain | 5.099 (5.082–5.124) | -34.92% | 52.506 (51.667–52.660) | -57.62% | 67,414 | 270.5 | 12.1940× |
| v2-ibc | 2.998 (2.990–3.003) | -41.20% | 40.699 (40.514–40.830) | -22.49% | 67,229 | 270.5 | 12.5395× |
| v2-deadflags | 2.622 (2.617–2.635) | -12.55% | 35.565 (35.553–37.077) | -12.62% | 70,763 | 269.0 | 9.2872× |
| v2-full | 2.608 (2.596–2.608) | -0.54% | 34.129 (33.975–34.407) | -4.04% | 43,828 | 261.1 | 9.0945× |
| v2-bounded16 | 2.619 (2.614–2.632) | +0.44% | 35.605 (35.534–35.651) | +4.32% | 49,862 | 254.2 | 9.1999× |

### Interpretation

- **Residency alone** took 5.47% longer on micro and 5.35% longer on OpenTTD than Stage 2. Dispatch still occurred about 151 million times in the game. A possible explanation is the cost of moving the whole register file on entry and exit without enough work between the two. The historical comparison also changes the compiler and dispatcher.
- **Direct chaining** cut game returns to 26.17 million and time by 57.62%. Micro time fell 34.92%. The almost unchanged dynamic code ratio is consistent with replacing the first word in place.
- **Inline IBC** cut game returns again to 2.27 million. On micro they dropped from 4,000,013 to 18. Game and micro time fell 22.49% and 41.20% respectively, despite higher expansion. These measurements count returns. Exact inline hit rates were not instrumented.
- **Dead flags, fast ALU and NZCV** cut game and micro time by 12.62% and 12.55%. This switch reduced published code and shortened the arithmetic path even though the game compiled more translations.
- **Trace fusion** cut game time by 4.04% and JIT compilations by 26,935. It raised total published bytes as well as guest coverage. Micro changed by only −0.54%. Three samples cannot establish how repeatable such a small effect is.
- **The 16 MiB budget** saved 6.9 MiB of median peak RSS against v2-full, with 6,034 additional median game compilations and a 4.32% time penalty. Micro changed by +0.44%.
- **Reference engines** were close on micro. Full took 2.18% longer than FEX and 0.96% less time than Box64EC. The OpenTTD gap remained large. Full took 2.67 times the FEX wall time and 2.84 times the Box64EC wall time. Neither these figures nor QEMU’s handling of barriers predicts physical ARM64 performance.

### Dispatcher and cache measurements

All columns after micro returns concern OpenTTD. Stage 2’s unchained block count supplies its return count. Each column is an independent median. Published host and guest bytes count successful translations. Live bytes count allocations in the current epoch at exit and can include unsuccessful publications. They exclude slab slack. Reclaimed maps are CURSE blocks. Patches count changed sites, including repatching. None of these counters gives dynamic guest instruction counts or unique code coverage. Stage 3A’s Rust L1 counters stay at zero in v2 because hits bypass Rust.

| Configuration | Micro returns | Game returns | Game patches | Guest bytes | Host bytes | Live bytes | Slabs reclaimed | Maps reclaimed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Stage 2 | 8,999,628 | 151,303,683 | — | — | — | — | — | — |
| Stage 3A + TRACE | 4,000,010 | 26,132,334 | 73,939 | 2,249,201 | 24,316,740 | — | 0 | 0 |
| v2-persist | 8,999,628 | 151,215,797 | 0 | 1,709,601 | 20,863,772 | 21,532,260 | 0 | 0 |
| v2-chain | 4,000,013 | 26,170,330 | 95,101 | 1,692,965 | 20,642,584 | 21,311,068 | 0 | 0 |
| v2-ibc | 18 | 2,265,631 | 94,607 | 1,689,896 | 21,190,156 | 21,788,036 | 0 | 0 |
| v2-deadflags | 18 | 2,191,910 | 109,337 | 1,761,296 | 16,357,448 | 16,773,352 | 0 | 0 |
| v2-full | 13 | 2,254,024 | 74,437 | 2,254,752 | 20,505,760 | 21,359,084 | 0 | 0 |
| v2-bounded16 | 13 | 2,221,593 | 75,015 | 2,537,101 | 23,343,164 | 7,489,104 | 16 | 34,530 |

## Separate instruments

The [timer run](https://github.com/kaosjammo/triwizard/blob/main/results/rune-v2-final-profile.jsonl) enabled only `HEX_PROFILE=1` on v2-full. These are elapsed **CNTVCT_EL0 virtual counter ticks**, with frequency from CNTFRQ_EL0. They are distinct from CPU cycles. Shares divide by the sum of the four phase totals across threads and can differ slightly from 100% due to rounding. Native EC includes waits until re-entry. Work before first dispatch falls outside the phase counters. Thread overlap, waits and instrumentation mean that converting the total to seconds does not yield launch wall time.

| Workload | Translated ticks | Dispatch | Compilation | EC | Total ticks | Hz |
|---|---:|---:|---:|---:|---:|---:|
| OpenTTD | 18,660,290,000 (53.17%) | 7,671,962,000 (21.86%) | 6,462,715,000 (18.42%) | 2,297,884,000 (6.55%) | 35,092,851,000 | 1,000,000,000 |
| Micro | 382,059,000 (90.22%) | 1,420,000 (0.34%) | 39,030,000 (9.22%) | 975,000 (0.23%) | 423,484,000 | 1,000,000,000 |

The [entry census](https://github.com/kaosjammo/triwizard/blob/main/results/rune-v2-final-hot.jsonl) enabled only `HEX_V2_HOT=1` on v2-full. It counts entries by translation, including chains and inline hits. The table gives the size of the smallest prefix sorted by visits that covers at least 90% of visits. Sizes include revocation gates and exclude counting instructions. Internal trace iterations do not cross the entry counter. Retranslations count separately. The instrument has capacity for 131,072 emissions. This is a code footprint, with no measurement of physical instruction-cache misses.

| Workload | Entry visits | Entered translations | Covering 90% | Bytes | KiB |
|---|---:|---:|---:|---:|---:|
| OpenTTD | 72,826,508 | 43,802 | 815 | 499,528 | 487.8 |
| Micro | 5,000,390 | 13 | 4 | 1,844 | 1.8 |

**Working hypotheses.** The microbenchmark revisits very little translated code. Its timing can be sensitive to shared Wine launch overhead and the small number of instructions in its inner loop. OpenTTD entered a broader set of translations and spent 40.28% of measured ticks in dispatch and compilation together. Frequent native transfers, mandatory work polling, compilation and conservative SSE or memory paths are candidates for the residual cost. The measurements cannot apportion that cost between them, measure another engine’s phase distribution or prove that a cache miss caused a slowdown. A physical ARM64 run and separate counts of compiler time, guest memory operations and native crossings would test those explanations.

## Simulation and checksum verification

All 18 timed v2 micro launches and both additional instrumented launches returned `TRIWIZARD aba8e2f9`. All 18 timed v2 100-tick saves and the two instrumented saves passed the state decoder, including CITY and INDY digests, and the complete-file comparison excluding exactly 32 bytes. The Stage 2 [replay](https://github.com/kaosjammo/triwizard/blob/main/results/stage3-reference.jsonl) used the frozen Stage 2 DLL. Its 88,976-byte save has SHA-256 `4a909ccf6181d82d8e0c78367636604732bf4e53bfdd6a08a7ad174fe9467c08`.

The runner checks the file length and hexadecimal DATE.id at offsets [50192, 50224). SHA-256 of all 88,944 other bytes was `2de427649a0414d6a3482177549284688637fccb72c69715cc7996578afbc5ea` in every case. A separate byte comparison of the last retained save from each of the eight prefixes found zero differences outside the ID and matched each original file digest to its trial. Earlier saves were replaced by subsequent launches. Their raw digests and comparison results remain in the JSONL. All eight untimed module probes loaded HEX without FEX or Box64EC.

## SIMD operand census

Before implementation, `cargo run -p hex-magic --example xmm -- .cache/openttd/openttd.exe` linearly decoded the OpenTTD 16.0 Win64 PE .text section (SHA-256 of the file `90c82ddd0136088cd705c95cbe3e249dd9455a5a2fc142693286e23b118e0af7`). Each explicit register operand counts once, including repeated operands. This is a static estimate. Embedded data may decode as instructions and hot loops have no extra weight.

| XMM | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Operands | 75,636 | 25,848 | 8,736 | 5,881 | 4,162 | 3,012 | 5,675 | 2,995 | 1,781 | 1,477 | 1,196 | 935 | 663 | 535 | 432 | 365 |

XMM0–13 cover 138,532 of 139,329 operands (99.43%). XMM14 and XMM15 are the least referenced pair. Keeping them in GuestState leaves v14 and v15 for temporary vectors.

## Convention and isolation

`HEX_ENGINE=stage2` selects the SPELL dispatcher with its optimisations disabled. `HEX_ENGINE=stage3a` and the unset default retain Stage 3A and its CHARM controls. `HEX_ENGINE=v2` uses a separate [code generator](../crates/hex-charm/src/v2/mod.rs) and [entry assembly](../crates/hex-charm/src/v2/entry.S) shared between the Linux ARM64 oracle and Wine ARM64EC. It uses `core` and `alloc` in the DLL. It ignores CHARM overrides and the Stage 3 pack. The four `HEX_V2_` optimisation switches default to 1, the cache to 64 MiB and both instruments to 0.

`HEX_V2_DIAG_UNSAFE_NO_BARRIERS` defaults to 0. Setting it to 1 on v2 removes `DMB ISH` from ordinary guest loads and stores for timing experiments. This breaks x86 TSO. Explicit fences, `LOCK` and memory `XCHG` retain their ordering. The summary records the effective setting as `diag_no_barriers` and lists the ARM64 extensions Wine exposes as `host_arm64_features`. A failed probe reports `unknown` and an empty selection reports `none`.

| Guest or role | Persistent ARM64EC location |
|---|---|
| RAX, RCX, RDX, RBX | x8, x0, x1, x27 |
| RSP, RBP, RSI, RDI | x15, x12, x25, x26 |
| R8, R9, R10, R11 | x2, x3, x4, x5 |
| R12, R13, R14, R15 | x19, x20, x21, x22 |
| GuestState, thread IBC | x17, x16 |
| TEB | x18 untouched. GS addressing reads GuestState on both hosts |
| XMM0–13 | v0–13, all 128 bits |
| XMM14–15 | GuestState |
| Temporary values | x6, x7, x9, x10, x11 and v14, v15 |

The entry saves x19–22, x25–27, x29, x30 and d8–15 once in a 16-byte-aligned 0x1a0-byte frame on Wine’s 0x40000-byte emulator stack. It loads the guest registers and executes one `BLR x6`. The link register points to the shared exit. That exit stores RIP from x6, kind from x7, auxiliary data from x9 and the resident register file, then restores the native frame. Hardware SP stays fixed inside translated code. Guest CALL and RET operate on x15. There is no hardware return stack for guest calls, FlagM or AFP. Guest memory ordering barriers remain enabled by default.

**Direct links.** An unlinked direct exit materialises a 64-bit target in x6, sets kind and auxiliary data and returns to the shared exit. This costs 4–7 words depending on the immediate, exceeding the 3–4 word target for high addresses. WARD records the first MOVZ word, checks the publication ticket and signed 26-bit branch displacement (−128 MiB to +128 MiB − 4), writes a single aligned B and flushes the instruction cache. The destination skips the IBC gate. A linked edge has no guest spill, reload, stack operation or per-block frame. Invalidation restores the saved word. Stage 3A sites still restore RET.

**Indirect links.** Each thread owns 4,096 pairs of 64-bit guest and host addresses (64 KiB). After guest stack effects, RET, indirect JMP and indirect CALL leave the target in x6. EOR, UBFX and ADD select `((rip >> 2) ^ (rip >> 14)) & 4095`. LDP, CMP, B.NE, CBZ and BR complete the probe. The zero-host check protects even an all-ones guest RIP. A hit executes those eight words and a revocable NOP at the target. A miss returns to Rust. The dispatcher checks native targets before translation and fills slots only from published guest entries.

On invalidation WARD can change the NOP to RET without writing another thread’s slots. The stale entry returns with the slot address in x7, outside the valid exit kinds 0–9. The shared exit converts it to a lookup at x6. At dispatch the owner clears its table on epoch or invalidation-generation change. A JIT guard keeps retired code and its CURSE maps valid until readers leave. The dispatcher polls `ProcessPendingCrossProcessEmulatorWork` on every v2 turn. No countdown ran in the tests. An indefinitely closed chain or internal trace loop can delay polling and reclamation indefinitely. The finite stress and game runs do not establish a bound on that delay.

**Instructions and exceptions.** With DEADFLAGS, liveness includes all arithmetic flags at external exits and before potentially faulting instructions. Eligible adjacent comparisons and conditional branches use native NZCV, with x86 flags materialised where observable. A dead-flag `add rax,rcx` is one `add x8,x8,x0`. The stack-relative load is one `ldr x1,[x15,#32]` followed by DMB. Scalar ADDSD retains SSE upper-lane, MXCSR and NaN handling, so it costs more than a scalar FADD. The [general lowering path](../crates/hex-charm/src/v2/lower.rs) remaps SPELL’s instruction-local temporaries. Under pressure and at internal joins they can spill into the first 256 bytes of the fixed frame. The atomic path rechecks its snapshot with exclusives and keeps spill traffic outside the reservation window.

CURSE checks the fault PC, the active x17 pointer and the persistent map. Recovery copies all GPRs from the exception’s host X registers, including x0, and XMM0–13 from V0–13. Memory supplies XMM14–15 and canonical RFLAGS. POP to memory, memory shifts and non-locked memory XADD defer observable updates until the destination store succeeds. A pilot failed the write-protected XADD test with guest exit 43. Its source register had changed before the store fault. Wine under QEMU also reported that store as a read. The fix defers the source update and corrects the write indicator only for recognised v2 store encodings on access violations. All pilot timings were excluded and the matrix restarted on the corrected binary.

## Cross-boundary and live correctness

[Selected gate output](rune-v2-gates.txt) records the build, selectors, disassembly, executable tests and frame digests. Linux native x86-64 was the OMEN oracle. ARM64 execution used QEMU. The PE tests used actual Win64 executables and the ARM64EC DLL under Hangover Wine, with no physical Windows on Arm machine involved.

| Gate | Result |
|---|---|
| Workspace and AArch64 tests | PASS · 42 host tests and 2 ARM64 tests, including contended aligned and misaligned LOCK XADD |
| SPELL, CHARM, RUNE v2 | PASS · each passed 4,713 deterministic and 2,048 random multi-instruction comparisons across 284 mnemonics and 32 further contracts |
| v2 without TRACE | PASS · 6,761 comparisons and 32 contracts each with IBC and DEADFLAGS both off and both on |
| Persistent boundaries | PASS · 7 additional native comparisons. Total across all five passes and boundaries was 33,812 comparisons, zero mismatches, plus 160 contract checks |
| Generated ARM64 | PASS · 3,340,936 words in the standard run and 23,441,217 words, zero forbidden registers and zero unknown encodings with the optional OpenTTD scan |
| DLL | PASS · PE32+ AMD64, CHPE v2, 18 redirects, ntdll.dll only, 20 exports, 58 ARM64EC COFF objects, zero forbidden registers |
| Selectors | PASS · release engine IDs 0, 1, 2 each handled 12 faults and produced the expected output. v2 also passed 12 write-protected XADD faults in release |
| EC and SMC | PASS · five-argument WriteFile, both XMM6 halves, adjustor forwarding to both kinds of destination, and a one-byte flush changing 17 to 23 via both indirect CALL and direct JMP. Separate TRACE-off run recorded 17 patched sites |
| SEH | PASS · 12 read faults and 12 write faults with BeginSimulation resumes, checking RIP, all 16 GPRs including RSP, all 32 XMM halves, EFLAGS masked by 0xed7 equal to 0xa96, and the write indicator for XADD |
| Concurrency and unwinding | PASS · four workers, 20,000 atomic increments, stack probes and exit codes. 16 C++ exceptions, destructor clean-up and 32 restored contexts |
| 2 MiB WARD | PASS · 128 passes × 8,192 rewritten targets. 94 slabs and 1,036,701 CURSE blocks reclaimed. 1,073,560 live bytes at exit |
| GDI | PASS · 800 × 600, 132 colours, byte-identical PNG to Stage 2. HEX loaded and zero FEX loads. SHA-256 `c923b967d8c732e5f76e86ecd6d26fe5a7183d645878e3437c2ac8f0f6882f41` |

The [seven new checks](../crates/hex-omen/src/boundaries.rs) use real WARD publication. They cover a 20 × 32 nested loop with twelve distinct ADD/JMP blocks per inner trip (16,723 guest instructions in one entry), carry and packed additions across every GPR and XMM including the v13 boundary, a directly chained CALL with inline RET, an indirect CALL/JMP table with inline RET, a deliberate same-slot collision, one-byte invalidation with a stale gate and a restored direct edge before refill, and a cold indirect CALL with a warm return. Unplanned exits fail the assertions.

The disassembly check counts every word in the captured OMEN streams, including boundary snapshots and the optional census prefix, and the three v2 variants in the matched-range scan. It rejects x13, x14, x18, x23, x24, x28, their W aliases, v16–31 and scalar aliases, unknown encodings and incomplete decoding. Static DLL object checks are separate. This is corpus coverage. It does not disassemble every future live JIT invocation or establish precise faults for every x86 instruction.

## Equivalent guest ranges

The [density helper](../crates/hex-magic/examples/density.rs) selects the first supported basic block at each OpenTTD runtime-function entry, fixes the start and length to SPELL’s span, disables fusion and checks matching coverage. 63,192 of 63,942 entries qualified, totalling 2,532,274 guest bytes. Counts include one four-byte revocation gate per IBC-enabled entry. They exclude the shared trampoline, slab slack and the census prefix. Patching changes a word in place.

| Compiler and switches | Host bytes | Host / guest |
|---|---:|---:|
| SPELL | 28,041,044 | 11.073464× |
| CHARM | 27,942,760 | 11.034651× |
| v2-persist or v2-chain | 29,451,176 | 11.630328× |
| v2-ibc | 29,866,120 | 11.794190× |
| v2-deadflags | 21,589,364 | 8.525682× |

On those identical ranges the final unfused variant saved **6,353,396 bytes (22.7372%) against CHARM** and **6,451,680 bytes (23.0080%) against SPELL**. Persistence alone grew code by 5.3982% against CHARM. IBC added 414,944 bytes including gates. DEADFLAGS and the associated fast ALU and NZCV paths removed 8,276,756 bytes (27.7129%) against v2-ibc. The experiment cannot split those three mechanisms further. The corpus matters. On OMEN’s short cases including contracts, v2 emitted 608,533 words against CHARM’s 509,758 (+19.38%) and SPELL’s 701,579 (−13.26%). The OpenTTD reduction is workload-specific.

## Trial design and attribution

The [TRIWIZARD script](https://github.com/kaosjammo/triwizard/blob/main/scripts/rune-v2-ablation.sh) ran the same release DLL in a fresh isolated prefix for each configuration. The run order was full, chain, bounded16, persist, deadflags and ibc, followed by two separate instruments. Each timed configuration had one untimed Wine load probe, three sequential 100-tick OpenTTD 16.0 simulations and three two-million-iteration microbenchmarks. The runner uses warm prefixes and starts a new Wine session each time. The simulation used the same executable, 64 × 64 map, null driver, configuration and seed 12345. Wall times include startup, world generation, saving and exit. They cannot establish ticks per second.

| Configuration | CHAIN | INLINE_IBC | DEADFLAGS | TRACE | WARD MiB |
|---|---:|---:|---:|---:|---:|
| v2-persist | 0 | 0 | 0 | 0 | 64 |
| v2-chain | 1 | 0 | 0 | 0 | 64 |
| v2-ibc | 1 | 1 | 0 | 0 | 64 |
| v2-deadflags | 1 | 1 | 1 | 0 | 64 |
| v2-full | 1 | 1 | 1 | 1 | 64 |
| v2-bounded16 | 1 | 1 | 1 | 1 | 16 |

The header switches have the `HEX_V2_` prefix. `HEX_CODE_CACHE_MB` sets WARD’s budget. `HEX_PROFILE=0` and `HEX_V2_HOT=0` applied to every timed v2 launch. Each raw row includes the effective DLL settings and checksums. No pack was used. Per-switch deltas estimate the incremental effect given the preceding switches. These are small, sequential samples without randomised repeats across configurations. Interactions, host load, translation order and page-cache warming can influence them. A comparison between v2-persist and a historical engine also changes the compiler, dispatch, memory ordering and cache implementation. It cannot isolate a causal register-residency effect.

The historical [Stage 2, FEX and Box64EC archive](https://github.com/kaosjammo/triwizard/blob/main/results/stage2-baseline.jsonl) and [Stage 3A with TRACE](https://github.com/kaosjammo/triwizard/blob/main/results/stage3-trace.jsonl) each supply ten micro and three simulation observations per engine. The first archive interleaved engines and ran a 10-tick leg before each 100-tick leg. Only the latter is reported. Stage 3A and v2 used 100 ticks alone. The archives match the host, compiler, workload hashes, Wine, ntdll, QEMU and configuration. They are historical references, without pairing or contemporaneous reruns. The reference runner disabled `FEX_TSOENABLED`, `FEX_VECTORTSOENABLED` and `FEX_MEMCPYSETTSOENABLED` for QEMU compatibility. HEX retains its barriers. The comparison uses archived output and binaries only. No FEX-Emu or Box64 source was consulted.

| Binary | SHA-256 |
|---|---|
| Frozen Stage 2 | `227f730d69d6a5e7136abc3d8f9c2f49244a80ceff8cb81f5db68efb5ba3d72a` |
| Archived Stage 3A | `9d189e0cd81b844194a7d0b4c8cef88be7cb33079e42b17f62a5868da60d1cfc` |
| v2 release from `c21c33f63f34e494f80826fd1ce0a0fc21040389` | `417886560869cf1758bd5a19d6d932b5d1df5d4cff7b704e6c0423a730e6d530` |

The frozen Stage 2 DLL remains in `.cache/stage2-reference/hex.dll`. The new DLL’s stage2 selector is a compatibility path. The benchmark numbers come from the original archive.

## Reproduction

Use a prepared HEX checkout with the pinned toolchain, OpenTTD, Wine, Xvfb and smoke fixtures. Run the following from HEX. The bridge script builds with tracing for the context logs. The memory and frame scripts restore a release build. The final comparison checks the captured PNG against the frozen Stage 2 frame.

```bash
source scripts/env.sh
cargo test --workspace --locked
cargo test --locked -p hex-omen --target aarch64-unknown-linux-gnu
cargo run -p hex-magic --example xmm -- "$OPENTTD_EXE"
OMEN_PDATA=1 scripts/verify-omen.sh
scripts/build-dll.sh
HEX_ENGINE=v2 crates/hex-rune/tests/bridge.sh
HEX_ENGINE=v2 crates/hex-rune/tests/mem_stress.sh
HEX_ENGINE=v2 scripts/openttd-xvfb.sh frame
cmp .cache/stage2-reference/openttd-hex-screenshot.png .cache/openttd-hex-screenshot.png
export HEX_DLL="$HEX_ROOT/target/hex-dll/hex.dll"
cd ../triwizard
cargo build --release --locked
scripts/rune-v2-ablation.sh rune-v2-repeat
scripts/rune-v2-report.sh rune-v2-repeat
cargo test --locked
```

Use a fresh label for each run. The checked-in dashboard uses `scripts/rune-v2-report.sh rune-v2-final reports/rune-v2-ablation.html`. The raw JSONL files retain all samples, including the unscored runs.
