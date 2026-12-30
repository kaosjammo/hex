# Cross-Project Coordination Workflow (HEX ↔ TRIWIZARD ↔ ALCHEMY)

This document defines the sustainable, autonomous engineering workflow linking three repositories:

| Repository | Role | Remote |
|---|---|---|
| **HEX** (`hex`) | x86-64 → ARM64EC dynamic binary translator (`hex.dll`) | `kaosjammo/hex` (public) |
| **TRIWIZARD** (`triwizard`) | Physical Android ARM64 hardware forensics, multi-workload, memory, thermal, and energy benchmarking harness | `kaosjammo/triwizard` (public) |
| **ALCHEMY** (`alchemy`) | Offline superoptimisation, symbolic Z3 equivalence checking, and microarchitecture-aware rewrite discovery | Local research repository |

## 1. Branch & Consolidation Policy

1. **Preserve experimental branches**: Dedicated research/feature branches (such as `feat/hex-compat-perf` and `feat/hex-rune-v2-perf`) are never force-pushed, rebased, or deleted on `origin`.
2. **Work in isolated worktrees/branches**: New integration or optimisation work branches off `main` (or merges validated experimental branches into an integration branch such as `feat/hex-unified-v2`) without overwriting active working trees.
3. **Never rewrite published history**: Consolidate validated improvements into `main` using normal merge or fast-forward commits.
4. **Tag verified milestones**: After a full physical-hardware release passes all gates and lands on `main`, apply an annotated tag (`v0.x.y`) referencing the exact `hex.dll` SHA-256 and TRIWIZARD evidence artefact.

## 2. Mandatory Verification Gates Before Merging to `main`

Every change proposed for `main` in HEX must pass **all six** host gates plus physical hardware validation and independent review:

```bash
source scripts/env.sh
cargo test --workspace --locked                       # 1. Unit & invariant suite
./scripts/verify-omen.sh                              # 2. Differential x86-64 vs AArch64 ISA oracle (0 mismatches)
./scripts/build-dll.sh                                # 3. ARM64EC PE/CHPE/export/forbidden-register verification
HEX_ENGINE=v2 crates/hex-rune/tests/bridge.sh         # 4. 7-test Win64 SEH/SMC/atomics/C++ bridge (v2)
HEX_ENGINE=stage3a crates/hex-rune/tests/bridge.sh    # 5. 7-test Win64 bridge (legacy Stage 3A regression guard)
crates/hex-rune/tests/mem_stress.sh                   # 6. WARD/CURSE slab & directory reclamation stress test
```

Followed by physical ARM64 hardware verification via TRIWIZARD:
- **OpenTTD 16.0 100k-tick forensics** (`triwizard run --suite forensics --ticks 100000 --iterations 3`): byte-identical canonical save SHA-256, `simpleperf` un-multiplexed PMU deltas, `/proc/<pid>/smaps` VMA PSS audit, and AIDL ThermalHAL + `cpufreq/stats/time_in_state` energy-proxy telemetry.
- **Diverse workload & sustained thermal/energy suite** (`triwizard/scripts/run-sustained-thermal.sh` and `run-cross-workloads-android.sh`): 17 CRC-verified kernels + compatibility/ISA/3D probes, reporting both default (`HEX_CRT_INTRINSICS=1`) and opt-out (`HEX_CRT_INTRINSICS=0`) numbers transparently.
- **Independent review & privacy audit**: A separate read-only reviewer inspects the full diff before merge; zero raw device serials, host paths, credentials, or unverified performance claims may enter published commits or reports.

## 3. ALCHEMY → HEX → TRIWIZARD Feedback Loop

Validated microarchitecture rules flow in one disciplined direction:

1. **Discover & prove in ALCHEMY**: Mine hot instruction windows from real binaries, prove equivalence symbolically with Z3 + differential QEMU checks, and measure on physical ARM64 microarchitectures (Cortex-X1, Cortex-A78, Cortex-A55, Cortex-X4) across both isolated and dependency-chain contexts.
2. **Promote only zero-regression or microarchitecture-gated rules into HEX**:
   - **Promoted**: Shifted-operand `MVN` fusion (`SAR/SHR/SHL/ROR/ROL + NOT → MVN rd, rd, <shift> #k`), validated in ALCHEMY across 6 physical cores and 2 dependency contexts with 23 material wins and 0 regressions.
   - **Rejected (documented)**: Blindly splitting shifted `ADD` sequences (LLVM predicted −24.3% cycles on FreeType, but physical Cortex-A55 regressed +46.9%); separating `AESE` and `AESMC` across interleaved blocks (breaks Cortex-X1 hardware `AESE+AESMC` macro-fusion, regressing AES-CTR by +30%).
   - **Next discovery targets**: `NOT; SAR → MVN asr` (commuted sign-shift inversion, 1,883 static words saved in ALCHEMY's Sign profile), 2–4 instruction SSE/NEON scalar-to-vector boundary sequences, and context-aware register-dependency breaking guarded by CPU MIDR microarchitecture detection.
3. **Verify end-to-end in TRIWIZARD**: Every promoted rule must prove a neutral-or-better result across speed, Peak PSS, `active GHz·s` compute energy, and sustained thermal stability before consolidation into `main`.

## 4. Reporting Standards

- Never claim "beats Native ARM64" globally unless proven across all four axes (speed, memory PSS, energy efficiency, sustained thermal behaviour) on diverse workloads.
- Quantify remaining architectural or compiler/ABI ceilings honestly with hardware PMU and `smaps` evidence (for example: ARM64 `FMADD` contraction vs x86-64 SSE2 double-rounding, missing SSE2 `pmulld`, ARM64EC 14-live-XMM register ceiling, and Hangover Wine + JIT RWX PSS baseline).
- Document regressions and unsuccessful experiments alongside wins so future autonomous runs do not repeat failed explorations.
