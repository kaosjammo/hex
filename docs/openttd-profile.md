# MAGIC instruction profile for OpenTTD 16.0 Win64

**Start with the 39 smoke mnemonics, then add `Movups` and `Shr`.** The smoke set matches 2,728,667 of the 2,914,872 valid instruction decodes in OpenTTD’s runtime function ranges (93.611898%). Adding those two mnemonics brings the match to 2,775,881 (95.231660%). This assumes support for every operand form of each mnemonic. The smoke binary alone exercises only 86 distinct forms across its full code section.

OpenTTD has **63,942 runtime function records** covering **79.4570%** of the file-backed code section. Its import table has **345 slots from 14 DLLs**. The most frequent 29 mnemonics cover 95% of the function scan, 71 cover 99% and all 504 cover 100%. Rank 28 falls just short at 94.999575%.

[Smoke profile](#helloexe) · [OpenTTD profile](#openttdexe) · [OpenTTD imports](#import-table-1) · [OpenTTD ranked mnemonics](#ranked-mnemonic-burn-down-1) · [OpenTTD forms](#top-80-instruction-forms-1)

## Stage 0 checklist

The two scans of `hello.exe` agree on all 39 mnemonics. Both include `Tzcnt` at RVAs `0x16e7` and `0x18ce` and `Fninit` at `0x1a25`. The smoke scan has no invalid ranges. It includes the linked startup code.

```text
Add   And   Bt   Call   Cmovne   Cmovns   Cmp   Dec   Fninit   Inc
Int3  Ja    Jae  Jb     Jbe      Je       Jg    Jge   Jl       Jle
Jmp   Jne   Jns  Js     Lea      Mov      Movsxd Movzx Nop     Not
Pop   Push  Ret  Sbb    Shl      Sub      Test  Tzcnt Xor
```

## Reading the OpenTTD results

- **AVX and x87 are present.** At RVA `0xc1b2b6`, AVX `Vpxor` clears an accumulator before an AVX2 loop using `Vpcmpeqb` and `Vpsubb` at `0xc1b2c0` and `0xc1b2c8`. At `0xce588c`, two x87 loads lead to an `Fprem` loop at `0xce58a0` with `Fnstsw` and two `Fstp` stores. These sequences were checked with `objdump`. Runtime tracing would establish which paths run on a particular CPU and workload.
- **Prefer the function scan for planning AOT work.** The exception directory lists ranges, which can include fragments of the same source function. The full sweep also captures leaf routines and alignment padding. It counts 1,204,808 `Int3` instructions, compared with 9,501 inside the recorded ranges. Seven additional mnemonics appear in the full sweep alone — `Fbld`, `Fcmovbe`, `Fiadd`, `Pavgb`, `Pcmpistri`, `Roundsd` and `Vpmaskmovq`.
- **Check rare instructions in context.** At `0xc9e097`, a return precedes what looks like a table of 32-bit RVAs. Decoding the bytes linearly produces an apparent `Fmulp` at `0xc9e099`. Embedded data can also produce invalid sequences. The two scans can lose and regain instruction alignment at different points. The expandable lists at the end give every invalid byte range. Invalid decodes are excluded from all frequency denominators.
- **Plan for Windows APIs as well as opcodes.** The imports include `RtlLookupFunctionEntry`, `RtlVirtualUnwind`, `CreateWindowExW`, `DispatchMessageW`, GDI `CreateDIBSection` and `BitBlt`, OpenGL `wglCreateContext` and `wglGetProcAddress`, WinMM `waveOutWrite` and `midiOutOpen`, Winsock `WSAIoctl` and `getaddrinfo`, and WinHTTP `WinHttpSendRequest`. Preserve the 23 Winsock and four OLE Automation ordinal imports. No SDL or DirectX DLL appears in the standard import table. The presence of `LoadLibraryW` and `GetProcAddress` leaves room for dynamic loading.

## Reproducing the scans

The tables below use `object` 0.36.7 and `iced-x86` 1.22.0 with the default 64-bit decoder options. Each scan counts every valid `Code` and `Mnemonic`. The library exposes all form counts, and the report lists the top 80 per scan. Each threshold is the smallest prefix reaching the target before rounding.

```bash
cd /home/mike/projects/hex && source scripts/env.sh
cargo run -p hex-magic --release -- scan .cache/smoke/hello.exe --markdown hello.md
cargo run -p hex-magic --release -- scan .cache/openttd/openttd.exe --markdown openttd.md
```

Omit `--markdown` for the terminal summary or pass `--markdown -` to stream Markdown to standard output. The input SHA-256 digests identify these builds.

| Input | SHA-256 |
|---|---|
| `hello.exe` | `6024b2d369f9dafdd2ba2d8c5199fed32cf3a2769827c0fd0cf25c11370a292b` |
| `openttd.exe` | `90c82ddd0136088cd705c95cbe3e249dd9455a5a2fc142693286e23b118e0af7` |

## `hello.exe`

AMD64 PE32+ · Windows console (3) · 13 sections · 54272 file bytes · 81920 image bytes<br>
Image base `0x140000000` · entry RVA `0x1250` · COFF timestamp `0x6b31a513`<br>
**17 runtime functions** cover 2627 of 3494 file-backed `.text` bytes (75.1860%). The section spans RVAs `0x1000..0x1da6`.

Each `.pdata` range starts a fresh decoder. The independent `.text` sweep includes leaf routines, padding and data. Both count valid static decodes, including possible data misread as code. Neither measures execution.

| Scan | Instructions | Mnemonics | Forms | Invalid ranges | Invalid bytes |
|---|---:|---:|---:|---:|---:|
| `.pdata` | 673 | 39 | 81 | 0 | 0 |
| `.text` | 1189 | 39 | 86 | 0 | 0 |

### Cumulative mnemonic coverage

| Target | .pdata mnemonics | .text mnemonics |
|---:|---:|---:|
| 50% | 4 | 2 |
| 80% | 11 | 9 |
| 90% | 15 | 14 |
| 95% | 21 | 17 |
| 99% | 33 | 29 |
| 99.9% | 39 | 38 |
| 100% | 39 | 39 |

### Instruction families

Each instruction counts once. LOCK and memory XCHG take priority, then string operations (including REP), then system instructions and traps (including INT3). Remaining forms use iced-x86 encoding and CPUID metadata. x87 includes FISTTP.

| Category | .pdata | Share | .text | Share |
|---|---:|---:|---:|---:|
| Base integer | 662 | 98.36553% | 743 | 62.48949% |
| SSE | 0 | 0.00000% | 0 | 0.00000% |
| SSE2 | 0 | 0.00000% | 0 | 0.00000% |
| SSE3 | 0 | 0.00000% | 0 | 0.00000% |
| SSSE3 | 0 | 0.00000% | 0 | 0.00000% |
| SSE4.1 | 0 | 0.00000% | 0 | 0.00000% |
| SSE4.2 | 0 | 0.00000% | 0 | 0.00000% |
| AVX | 0 | 0.00000% | 0 | 0.00000% |
| AVX2 | 0 | 0.00000% | 0 | 0.00000% |
| FMA | 0 | 0.00000% | 0 | 0.00000% |
| AVX-512 | 0 | 0.00000% | 0 | 0.00000% |
| BMI1 | 2 | 0.29718% | 2 | 0.16821% |
| BMI2 | 0 | 0.00000% | 0 | 0.00000% |
| x87 | 1 | 0.14859% | 1 | 0.08410% |
| Atomics / LOCK | 0 | 0.00000% | 0 | 0.00000% |
| String / REP | 0 | 0.00000% | 0 | 0.00000% |
| System / special | 8 | 1.18871% | 443 | 37.25820% |
| Other extensions | 0 | 0.00000% | 0 | 0.00000% |

### Import table

9 DLLs and 32 slots. `#N` denotes an ordinal. Counts include continuation rows.

| DLL | Slots | Imports in table order |
|---|---:|---|
| `KERNEL32.dll` | 4 | `GetLastError` `SetUnhandledExceptionFilter` `VirtualProtect` `VirtualQuery` |
| `api-ms-win-crt-environment-l1-1-0.dll` | 1 | `__p__environ` |
| `api-ms-win-crt-heap-l1-1-0.dll` | 2 | `_set_new_mode` `malloc` |
| `api-ms-win-crt-locale-l1-1-0.dll` | 1 | `_configthreadlocale` |
| `api-ms-win-crt-math-l1-1-0.dll` | 1 | `__setusermatherr` |
| `api-ms-win-crt-private-l1-1-0.dll` | 1 | `memcpy` |
| `api-ms-win-crt-runtime-l1-1-0.dll` | 14 | `__p___argc` `__p___argv` `_configure_narrow_argv` `_crt_atexit` `_exit` `_fpreset` `_initialize_narrow_environment` `_initterm` |
| | | `_initterm_e` `_seh_filter_exe` `_set_app_type` `_set_invalid_parameter_handler` `abort` `exit` |
| `api-ms-win-crt-stdio-l1-1-0.dll` | 7 | `__acrt_iob_func` `__p__commode` `__p__fmode` `__stdio_common_vfprintf` `fflush` `puts` `setvbuf` |
| `api-ms-win-crt-string-l1-1-0.dll` | 1 | `strlen` |

### Ranked mnemonic burn-down

Each scan ranks independently by frequency, breaking ties by iced-x86 enum value. Percentages are cumulative.

| Rank | .pdata mnemonic | Count | Covered | .text mnemonic | Count | Covered |
|---:|---|---:|---:|---|---:|---:|
| 1 | `Mov` | 199 | 29.569094% | `Int3` | 443 | 37.258200% |
| 2 | `Call` | 72 | 40.267459% | `Mov` | 205 | 54.499579% |
| 3 | `Lea` | 46 | 47.102526% | `Call` | 72 | 60.555088% |
| 4 | `Cmp` | 40 | 53.046062% | `Jmp` | 49 | 64.676198% |
| 5 | `Push` | 37 | 58.543834% | `Lea` | 48 | 68.713204% |
| 6 | `Add` | 32 | 63.298663% | `Cmp` | 43 | 72.329689% |
| 7 | `Pop` | 32 | 68.053492% | `Push` | 39 | 75.609756% |
| 8 | `Sub` | 29 | 72.362556% | `Pop` | 34 | 78.469302% |
| 9 | `Test` | 24 | 75.928678% | `Add` | 32 | 81.160639% |
| 10 | `Jne` | 21 | 79.049034% | `Sub` | 32 | 83.851976% |
| 11 | `Je` | 18 | 81.723626% | `Test` | 27 | 86.122792% |
| 12 | `Xor` | 18 | 84.398217% | `Nop` | 24 | 88.141295% |
| 13 | `Jmp` | 15 | 86.627043% | `Jne` | 22 | 89.991590% |
| 14 | `Nop` | 14 | 88.707281% | `Xor` | 21 | 91.757780% |
| 15 | `Ret` | 10 | 90.193165% | `Je` | 19 | 93.355761% |
| 16 | `Movzx` | 8 | 91.381872% | `Ret` | 18 | 94.869638% |
| 17 | `Int3` | 8 | 92.570579% | `Movzx` | 8 | 95.542473% |
| 18 | `Movsxd` | 6 | 93.462110% | `Movsxd` | 6 | 96.047098% |
| 19 | `Inc` | 5 | 94.205052% | `Inc` | 5 | 96.467620% |
| 20 | `Jae` | 5 | 94.947994% | `Ja` | 5 | 96.888141% |
| 21 | `Dec` | 4 | 95.542348% | `Jae` | 5 | 97.308663% |
| 22 | `Ja` | 4 | 96.136701% | `Dec` | 4 | 97.645080% |
| 23 | `Jle` | 4 | 96.731055% | `Jb` | 4 | 97.981497% |
| 24 | `Jb` | 3 | 97.176820% | `Jle` | 4 | 98.317914% |
| 25 | `Jbe` | 2 | 97.473997% | `And` | 2 | 98.486123% |
| 26 | `Jge` | 2 | 97.771174% | `Jbe` | 2 | 98.654331% |
| 27 | `Shl` | 2 | 98.068351% | `Jge` | 2 | 98.822540% |
| 28 | `Tzcnt` | 2 | 98.365527% | `Shl` | 2 | 98.990749% |
| 29 | `And` | 1 | 98.514116% | `Tzcnt` | 2 | 99.158957% |
| 30 | `Bt` | 1 | 98.662704% | `Bt` | 1 | 99.243061% |
| 31 | `Cmovne` | 1 | 98.811293% | `Cmovne` | 1 | 99.327166% |
| 32 | `Cmovns` | 1 | 98.959881% | `Cmovns` | 1 | 99.411270% |
| 33 | `Fninit` | 1 | 99.108470% | `Fninit` | 1 | 99.495374% |
| 34 | `Jg` | 1 | 99.257058% | `Jg` | 1 | 99.579479% |
| 35 | `Jl` | 1 | 99.405646% | `Jl` | 1 | 99.663583% |
| 36 | `Jns` | 1 | 99.554235% | `Jns` | 1 | 99.747687% |
| 37 | `Js` | 1 | 99.702823% | `Js` | 1 | 99.831791% |
| 38 | `Not` | 1 | 99.851412% | `Not` | 1 | 99.915896% |
| 39 | `Sbb` | 1 | 100.000000% | `Sbb` | 1 | 100.000000% |

### Top 80 instruction forms

| Rank | .pdata form | Count | .text form | Count |
|---:|---|---:|---|---:|
| 1 | `Mov_rm64_r64` | 67 | `Int3` | 443 |
| 2 | `Call_rel32_64` | 61 | `Mov_rm64_r64` | 68 |
| 3 | `Mov_r64_rm64` | 59 | `Mov_r64_rm64` | 62 |
| 4 | `Lea_r64_m` | 41 | `Call_rel32_64` | 61 |
| 5 | `Push_r64` | 37 | `Lea_r64_m` | 43 |
| 6 | `Pop_r64` | 32 | `Push_r64` | 39 |
| 7 | `Add_rm64_imm8` | 23 | `Pop_r64` | 34 |
| 8 | `Sub_rm64_imm8` | 23 | `Jmp_rm64` | 33 |
| 9 | `Mov_r32_rm32` | 23 | `Add_rm64_imm8` | 23 |
| 10 | `Xor_rm32_r32` | 18 | `Sub_rm64_imm8` | 23 |
| 11 | `Mov_rm32_r32` | 18 | `Mov_r32_rm32` | 23 |
| 12 | `Mov_r32_imm32` | 18 | `Xor_rm32_r32` | 21 |
| 13 | `Jne_rel8_64` | 15 | `Mov_r32_imm32` | 20 |
| 14 | `Cmp_rm32_imm8` | 14 | `Mov_rm32_r32` | 18 |
| 15 | `Cmp_rm64_r64` | 11 | `Retnq` | 18 |
| 16 | `Je_rel8_64` | 11 | `Jne_rel8_64` | 16 |
| 17 | `Test_rm32_r32` | 11 | `Cmp_rm32_imm8` | 14 |
| 18 | `Call_rm64` | 11 | `Nop_rm16` | 14 |
| 19 | `Test_rm64_r64` | 10 | `Je_rel8_64` | 12 |
| 20 | `Retnq` | 10 | `Test_rm64_r64` | 12 |
| 21 | `Jmp_rel8_64` | 10 | `Cmp_rm64_r64` | 11 |
| 22 | `Int3` | 8 | `Test_rm32_r32` | 11 |
| 23 | `Je_rel32_64` | 7 | `Call_rm64` | 11 |
| 24 | `Add_rm64_r64` | 6 | `Jmp_rel8_64` | 10 |
| 25 | `Movsxd_r64_rm32` | 6 | `Je_rel32_64` | 7 |
| 26 | `Cmp_rm64_imm8` | 6 | `Add_rm64_r64` | 6 |
| 27 | `Mov_rm64_imm32` | 6 | `Sub_rm64_r64` | 6 |
| 28 | `Nop_rm16` | 6 | `Movsxd_r64_rm32` | 6 |
| 29 | `Jne_rel32_64` | 6 | `Cmp_rm64_imm8` | 6 |
| 30 | `Sub_rm64_r64` | 5 | `Mov_rm64_imm32` | 6 |
| 31 | `Lea_r32_m` | 5 | `Jmp_rel32_64` | 6 |
| 32 | `Nopd` | 4 | `Nop_rm32` | 6 |
| 33 | `Mov_rm8_imm8` | 4 | `Jne_rel32_64` | 6 |
| 34 | `Jmp_rel32_64` | 4 | `Lea_r32_m` | 5 |
| 35 | `Nop_rm32` | 4 | `Jb_rel8_64` | 4 |
| 36 | `Movzx_r32_rm8` | 4 | `Nopd` | 4 |
| 37 | `Movzx_r32_rm16` | 4 | `Mov_rm8_imm8` | 4 |
| 38 | `Jb_rel8_64` | 3 | `Movzx_r32_rm8` | 4 |
| 39 | `Jae_rel8_64` | 3 | `Movzx_r32_rm16` | 4 |
| 40 | `Jle_rel8_64` | 3 | `Jae_rel8_64` | 3 |
| 41 | `Mov_rm32_imm32` | 3 | `Ja_rel8_64` | 3 |
| 42 | `Inc_rm64` | 3 | `Jle_rel8_64` | 3 |
| 43 | `Cmp_rm32_r32` | 2 | `Mov_rm32_imm32` | 3 |
| 44 | `Cmp_r64_rm64` | 2 | `Inc_rm64` | 3 |
| 45 | `Ja_rel8_64` | 2 | `Cmp_rm32_r32` | 2 |
| 46 | `Cmp_rm8_imm8` | 2 | `Cmp_r64_rm64` | 2 |
| 47 | `Cmp_rm16_imm16` | 2 | `Cmp_RAX_imm32` | 2 |
| 48 | `Shl_rm64_CL` | 2 | `Cmp_rm8_imm8` | 2 |
| 49 | `Inc_rm32` | 2 | `Cmp_rm16_imm16` | 2 |
| 50 | `Dec_rm64` | 2 | `Shl_rm64_CL` | 2 |
| 51 | `Jae_rel32_64` | 2 | `Test_rm8_imm8` | 2 |
| 52 | `Ja_rel32_64` | 2 | `Inc_rm32` | 2 |
| 53 | `Tzcnt_r32_rm32` | 2 | `Dec_rm64` | 2 |
| 54 | `Add_rm32_r32` | 1 | `Jae_rel32_64` | 2 |
| 55 | `Add_r32_rm32` | 1 | `Ja_rel32_64` | 2 |
| 56 | `Add_r64_rm64` | 1 | `Tzcnt_r32_rm32` | 2 |
| 57 | `Sub_r64_rm64` | 1 | `Add_rm32_r32` | 1 |
| 58 | `Jbe_rel8_64` | 1 | `Add_r32_rm32` | 1 |
| 59 | `Jns_rel8_64` | 1 | `Add_r64_rm64` | 1 |
| 60 | `Jl_rel8_64` | 1 | `And_r32_rm32` | 1 |
| 61 | `Jge_rel8_64` | 1 | `Sub_r64_rm64` | 1 |
| 62 | `Jg_rel8_64` | 1 | `Sub_RAX_imm32` | 1 |
| 63 | `Cmp_rm32_imm32` | 1 | `Cmp_EAX_imm32` | 1 |
| 64 | `Sbb_rm32_imm8` | 1 | `Jbe_rel8_64` | 1 |
| 65 | `And_rm32_imm8` | 1 | `Jns_rel8_64` | 1 |
| 66 | `Test_rm8_r8` | 1 | `Jl_rel8_64` | 1 |
| 67 | `Test_rm16_r16` | 1 | `Jge_rel8_64` | 1 |
| 68 | `Mov_r64_imm64` | 1 | `Jg_rel8_64` | 1 |
| 69 | `Fninit` | 1 | `Sub_rm64_imm32` | 1 |
| 70 | `Test_rm8_imm8` | 1 | `Cmp_rm32_imm32` | 1 |
| 71 | `Not_rm64` | 1 | `Sbb_rm32_imm8` | 1 |
| 72 | `Dec_rm8` | 1 | `And_rm32_imm8` | 1 |
| 73 | `Dec_rm32` | 1 | `Test_rm8_r8` | 1 |
| 74 | `Jmp_rm64` | 1 | `Test_rm16_r16` | 1 |
| 75 | `Cmovne_r64_rm64` | 1 | `Mov_r64_imm64` | 1 |
| 76 | `Cmovns_r64_rm64` | 1 | `Fninit` | 1 |
| 77 | `Jbe_rel32_64` | 1 | `Not_rm64` | 1 |
| 78 | `Js_rel32_64` | 1 | `Dec_rm8` | 1 |
| 79 | `Jge_rel32_64` | 1 | `Dec_rm32` | 1 |
| 80 | `Jle_rel32_64` | 1 | `Cmovne_r64_rm64` | 1 |

## `openttd.exe`

AMD64 PE32+ · Windows GUI (2) · 7 sections · 18909520 file bytes · 21016576 image bytes<br>
Image base `0x140000000` · entry RVA `0xc8c0f0` · COFF timestamp `0x6b267967`<br>
**63942 runtime functions** cover 11418597 of 14370796 file-backed `.text` bytes (79.4570%). The section spans RVAs `0x1000..0xdb57ec`.

Each `.pdata` range starts a fresh decoder. The independent `.text` sweep includes leaf routines, padding and data. Both count valid static decodes, including possible data misread as code. Neither measures execution.

| Scan | Instructions | Mnemonics | Forms | Invalid ranges | Invalid bytes |
|---|---:|---:|---:|---:|---:|
| `.pdata` | 2914872 | 504 | 910 | 1122 | 4981 |
| `.text` | 4608128 | 511 | 931 | 860 | 4477 |

### Cumulative mnemonic coverage

| Target | .pdata mnemonics | .text mnemonics |
|---:|---:|---:|
| 50% | 3 | 2 |
| 80% | 12 | 10 |
| 90% | 19 | 16 |
| 95% | 29 | 24 |
| 99% | 71 | 59 |
| 99.9% | 230 | 218 |
| 100% | 504 | 511 |

### Instruction families

Each instruction counts once. LOCK and memory XCHG take priority, then string operations (including REP), then system instructions and traps (including INT3). Remaining forms use iced-x86 encoding and CPUID metadata. x87 includes FISTTP.

| Category | .pdata | Share | .text | Share |
|---|---:|---:|---:|---:|
| Base integer | 2796985 | 95.95567% | 3275590 | 71.08288% |
| SSE | 64930 | 2.22754% | 75128 | 1.63034% |
| SSE2 | 19964 | 0.68490% | 23812 | 0.51674% |
| SSE3 | 0 | 0.00000% | 0 | 0.00000% |
| SSSE3 | 238 | 0.00817% | 391 | 0.00849% |
| SSE4.1 | 351 | 0.01204% | 783 | 0.01699% |
| SSE4.2 | 100 | 0.00343% | 160 | 0.00347% |
| AVX | 9561 | 0.32801% | 11806 | 0.25620% |
| AVX2 | 3162 | 0.10848% | 4348 | 0.09436% |
| FMA | 321 | 0.01101% | 321 | 0.00697% |
| AVX-512 | 8 | 0.00027% | 8 | 0.00017% |
| BMI1 | 132 | 0.00453% | 172 | 0.00373% |
| BMI2 | 8 | 0.00027% | 11 | 0.00024% |
| x87 | 143 | 0.00491% | 168 | 0.00365% |
| Atomics / LOCK | 1611 | 0.05527% | 1715 | 0.03722% |
| String / REP | 717 | 0.02460% | 757 | 0.01643% |
| System / special | 16527 | 0.56699% | 1212810 | 26.31893% |
| Other extensions | 114 | 0.00391% | 148 | 0.00321% |

### Import table

14 DLLs and 345 slots. `#N` denotes an ordinal. Counts include continuation rows.

| DLL | Slots | Imports in table order |
|---|---:|---|
| `ADVAPI32.dll` | 3 | `RegOpenKeyExW` `RegCloseKey` `RegQueryValueExW` |
| `GDI32.dll` | 21 | `GetGlyphOutlineW` `EnumFontFamiliesExW` `DeleteObject` `DeleteDC` `SetMapMode` `BitBlt` `GetOutlineTextMetricsW` `CreatePalette` |
| | | `RealizePalette` `SelectPalette` `SetPixelFormat` `CreateDIBSection` `SetDIBColorTable` `SwapBuffers` `GetGlyphIndicesW` `AddFontResourceExW` |
| | | `ChoosePixelFormat` `SelectObject` `CreateCompatibleDC` `CreateFontIndirectW` `GetStockObject` |
| `IMM32.dll` | 7 | `ImmSetCompositionWindow` `ImmNotifyIME` `ImmGetCompositionStringW` `ImmReleaseContext` `ImmGetContext` `ImmGetProperty` `ImmSetCandidateWindow` |
| `KERNEL32.dll` | 184 | `HeapFree` `SetFilePointerEx` `UnhandledExceptionFilter` `IsDebuggerPresent` `RtlVirtualUnwind` `SetConsoleCtrlHandler` `GetTimeZoneInformation` `GetModuleHandleExW` |
| | | `FreeLibraryAndExitThread` `ExitThread` `HeapAlloc` `ReadConsoleW` `GetConsoleMode` `ReadFile` `CreatePipe` `SetStdHandle` |
| | | `RtlUnwind` `FlsFree` `FlsSetValue` `FlsGetValue` `FlsAlloc` `IsThreadAFiber` `VirtualProtect` `LoadLibraryExW` |
| | | `GetDateFormatW` `GetTimeFormatW` `LCMapStringW` `GetLocaleInfoW` `GetConsoleOutputCP` `SetLastError` `InterlockedFlushSList` `InterlockedPushEntrySList` |
| | | `RtlUnwindEx` `RtlLookupFunctionEntry` `RtlPcToFileHeader` `InitializeSListHead` `GetSystemTimeAsFileTime` `IsProcessorFeaturePresent` `GetStartupInfoW` `GetStringTypeW` |
| | | `GetCPInfo` `CompareStringEx` `LCMapStringEx` `DecodePointer` `EncodePointer` `InitializeCriticalSectionEx` `CreateSymbolicLinkW` `GetFileInformationByHandleEx` |
| | | `CreateHardLinkW` `MoveFileExW` `CopyFile2` `CreateDirectoryExW` `WriteConsoleW` `GetFileSize` `GetLastError` `GetSystemInfo` |
| | | `LocalFree` `FormatMessageW` `ExpandEnvironmentStringsW` `CloseHandle` `SetEvent` `WaitForSingleObject` `CreateEventW` `Sleep` |
| | | `GetModuleHandleW` `RtlCaptureContext` `RaiseException` `SetUnhandledExceptionFilter` `AddVectoredExceptionHandler` `GetCurrentProcess` `ExitProcess` `TerminateProcess` |
| | | `GetCurrentThread` `VirtualAlloc` `GetLocaleInfoEx` `GetUserDefaultLCID` `GetProcAddress` `LoadLibraryW` `GlobalMemoryStatusEx` `GetVersionExA` |
| | | `GetStdHandle` `GetCurrentDirectoryW` `GetDiskFreeSpaceExW` `GetFileAttributesW` `GetFullPathNameW` `GetLogicalDriveStringsW` `SetErrorMode` `GetModuleFileNameW` |
| | | `GlobalUnlock` `GlobalLock` `CompareStringW` `MultiByteToWideChar` `WideCharToMultiByte` `GetLocaleInfoA` `GetUserDefaultUILanguage` `AllocConsole` |
| | | `FreeConsole` `GetConsoleScreenBufferInfo` `SetConsoleScreenBufferSize` `SignalObjectAndWait` `CreateThread` `LoadLibraryA` `VerSetConditionMask` `VerifyVersionInfoW` |
| | | `SetConsoleTitleW` `GetCommandLineW` `SetConsoleOutputCP` `GetTickCount` `CreateFileW` `InitializeCriticalSection` `EnterCriticalSection` `LeaveCriticalSection` |
| | | `DeleteCriticalSection` `ReleaseSemaphore` `CreateSemaphoreW` `GetCurrentThreadId` `OpenThread` `TerminateThread` `SuspendThread` `ResumeThread` |
| | | `GetProcessId` `GetThreadContext` `VirtualQueryEx` `WriteFile` `DuplicateHandle` `SetNamedPipeHandleState` `TransactNamedPipe` `WaitNamedPipeW` |
| | | `ResetEvent` `WaitForMultipleObjects` `GetCurrentProcessId` `GetFileType` `EnumSystemLocalesW` `DeviceIoControl` `AreFileApisANSI` `CreateFile2` |
| | | `GetTempPathW` `SetFileTime` `SetFileInformationByHandle` `SetFileAttributesW` `GetFinalPathNameByHandleW` `GetFileInformationByHandle` `GetFileAttributesExW` `FindNextFileW` |
| | | `FindFirstFileExW` `FlushFileBuffers` `FindFirstFileW` `FindClose` `CreateDirectoryW` `SetCurrentDirectoryW` `GetTickCount64` `TryAcquireSRWLockShared` |
| | | `AcquireSRWLockShared` `ReleaseSRWLockShared` `SleepConditionVariableSRW` `WakeAllConditionVariable` `WakeConditionVariable` `GetSystemTimePreciseAsFileTime` `QueryPerformanceFrequency` `QueryPerformanceCounter` |
| | | `TryAcquireSRWLockExclusive` `AcquireSRWLockExclusive` `ReleaseSRWLockExclusive` `GetLogicalProcessorInformationEx` `GetExitCodeThread` `SwitchToThread` `WaitForSingleObjectEx` `FormatMessageA` |
| | | `GetFileSizeEx` `SetEndOfFile` `DeleteFileW` `HeapReAlloc` `IsValidLocale` `IsValidCodePage` `GetACP` `GetOEMCP` |
| | | `GetCommandLineA` `GetEnvironmentStringsW` `FreeEnvironmentStringsW` `SetEnvironmentVariableW` `GetProcessHeap` `OutputDebugStringW` `HeapSize` `FreeLibrary` |
| `OLEAUT32.dll` | 4 | `#201` `#200` `#6` `#7` |
| `OPENGL32.dll` | 4 | `wglGetProcAddress` `wglDeleteContext` `wglCreateContext` `wglMakeCurrent` |
| `SHELL32.dll` | 2 | `SHGetFolderPathW` `ShellExecuteW` |
| `USER32.dll` | 49 | `EnumDisplaySettingsW` `ChangeDisplaySettingsW` `LoadIconW` `MonitorFromWindow` `GetDesktopWindow` `GetWindowLongPtrW` `GetWindowLongW` `GetMonitorInfoW` |
| | | `EnumDisplayMonitors` `LoadCursorW` `SetWindowLongPtrW` `DialogBoxParamW` `DefWindowProcW` `ShowWindow` `SetRectEmpty` `SetRect` |
| | | `ClientToScreen` `SetCursorPos` `AdjustWindowRect` `ValidateRect` `GetUpdateRect` `GetWindowDC` `SetCapture` `MapVirtualKeyW` |
| | | `GetAsyncKeyState` `DestroyWindow` `CreateWindowExW` `RegisterClassW` `PeekMessageW` `DispatchMessageW` `TranslateMessage` `TrackMouseEvent` |
| | | `GetKeyboardLayout` `ReleaseCapture` `IsClipboardFormatAvailable` `GetClipboardData` `CloseClipboard` `OpenClipboard` `ReleaseDC` `GetDC` |
| | | `ShowCursor` `MessageBoxW` `GetWindowRect` `GetSystemMetrics` `GetActiveWindow` `SendDlgItemMessageW` `SetDlgItemTextW` `GetDlgItem` |
| | | `SetWindowPos` |
| `USP10.dll` | 7 | `ScriptFreeCache` `ScriptItemize` `ScriptLayout` `ScriptShape` `ScriptPlace` `ScriptBreak` `ScriptGetLogicalWidths` |
| `WINHTTP.dll` | 12 | `WinHttpOpenRequest` `WinHttpReceiveResponse` `WinHttpQueryDataAvailable` `WinHttpQueryHeaders` `WinHttpConnect` `WinHttpCloseHandle` `WinHttpOpen` `WinHttpCrackUrl` |
| | | `WinHttpSetStatusCallback` `WinHttpSendRequest` `WinHttpSetTimeouts` `WinHttpReadData` |
| `WINMM.dll` | 21 | `timeKillEvent` `timeSetEvent` `midiOutGetNumDevs` `midiOutGetDevCapsW` `midiOutOpen` `waveOutReset` `waveOutWrite` `waveOutUnprepareHeader` |
| | | `waveOutPrepareHeader` `waveOutClose` `waveOutOpen` `timeEndPeriod` `timeBeginPeriod` `timeGetDevCaps` `timeGetTime` `midiOutReset` |
| | | `midiOutLongMsg` `midiOutShortMsg` `midiOutUnprepareHeader` `midiOutPrepareHeader` `midiOutClose` |
| `WS2_32.dll` | 27 | `#2` `#3` `#5` `#6` `#8` `#1` `#20` `#17` |
| | | `#4` `#19` `#18` `#16` `#151` `#7` `#10` `WSAIoctl` |
| | | `#111` `#116` `#115` `getnameinfo` `freeaddrinfo` `getaddrinfo` `#23` `#21` |
| | | `#15` `#13` `#9` |
| `bcrypt.dll` | 1 | `BCryptGenRandom` |
| `ole32.dll` | 3 | `CoInitializeEx` `CoUninitialize` `CoCreateInstance` |

### Ranked mnemonic burn-down

Each scan ranks independently by frequency, breaking ties by iced-x86 enum value. Percentages are cumulative.

| Rank | .pdata mnemonic | Count | Covered | .text mnemonic | Count | Covered |
|---:|---|---:|---:|---|---:|---:|
| 1 | `Mov` | 1091024 | 37.429568% | `Mov` | 1298663 | 28.182008% |
| 2 | `Lea` | 219943 | 44.975114% | `Int3` | 1204808 | 54.327289% |
| 3 | `Call` | 188026 | 51.425689% | `Lea` | 254300 | 59.845799% |
| 4 | `Cmp` | 161318 | 56.959997% | `Call` | 188027 | 63.926132% |
| 5 | `Add` | 114982 | 60.904664% | `Cmp` | 183202 | 67.901760% |
| 6 | `Movzx` | 97711 | 64.256818% | `Ret` | 136016 | 70.853414% |
| 7 | `Pop` | 97623 | 67.605953% | `Add` | 125607 | 73.579184% |
| 8 | `Sub` | 90827 | 70.721939% | `Movzx` | 116138 | 76.099470% |
| 9 | `Je` | 83704 | 73.593557% | `Jmp` | 100372 | 78.277622% |
| 10 | `Push` | 82818 | 76.434780% | `Pop` | 97668 | 80.397094% |
| 11 | `Jmp` | 68786 | 78.794609% | `Sub` | 96971 | 82.501441% |
| 12 | `Xor` | 64997 | 81.024450% | `Je` | 93009 | 84.519809% |
| 13 | `Test` | 64881 | 83.250311% | `Push` | 82830 | 86.317285% |
| 14 | `Jne` | 55585 | 85.157256% | `Xor` | 70942 | 87.856783% |
| 15 | `Ret` | 52787 | 86.968210% | `Test` | 70744 | 89.391983% |
| 16 | `Nop` | 37084 | 88.240444% | `Jne` | 63639 | 90.772999% |
| 17 | `Movups` | 30215 | 89.277025% | `Nop` | 39246 | 91.624668% |
| 18 | `Jb` | 20479 | 89.979594% | `Movups` | 37581 | 92.440206% |
| 19 | `And` | 18686 | 90.620652% | `Jb` | 22584 | 92.930296% |
| 20 | `Shr` | 16999 | 91.203833% | `And` | 21996 | 93.407627% |
| 21 | `Jbe` | 16514 | 91.770376% | `Shr` | 20974 | 93.862779% |
| 22 | `Ja` | 16393 | 92.332768% | `Ja` | 18159 | 94.256844% |
| 23 | `Or` | 14664 | 92.835843% | `Jbe` | 17278 | 94.631790% |
| 24 | `Movaps` | 14445 | 93.331405% | `Or` | 16988 | 95.000443% |
| 25 | `Shl` | 13309 | 93.787995% | `Shl` | 16309 | 95.354361% |
| 26 | `Inc` | 12954 | 94.232405% | `Movaps` | 14693 | 95.673210% |
| 27 | `Jae` | 12391 | 94.657501% | `Inc` | 14373 | 95.985116% |
| 28 | `Sar` | 9971 | 94.999575% | `Jae` | 13598 | 96.280203% |
| 29 | `Int3` | 9501 | 95.325524% | `Sar` | 12277 | 96.546624% |
| 30 | `Xorps` | 8944 | 95.632364% | `Xorps` | 10189 | 96.767733% |
| 31 | `Imul` | 8636 | 95.928638% | `Imul` | 10029 | 96.985370% |
| 32 | `Movsxd` | 7935 | 96.200862% | `Movsxd` | 8609 | 97.172192% |
| 33 | `Int` | 6744 | 96.432228% | `Int` | 7705 | 97.339397% |
| 34 | `Dec` | 5277 | 96.613265% | `Dec` | 6423 | 97.478781% |
| 35 | `Movsd` | 4933 | 96.782500% | `Movsd` | 5654 | 97.601477% |
| 36 | `Jge` | 4221 | 96.927309% | `Jge` | 4510 | 97.699348% |
| 37 | `Jle` | 4020 | 97.065223% | `Jle` | 4293 | 97.792509% |
| 38 | `Movss` | 3458 | 97.183856% | `Cmovb` | 4091 | 97.881287% |
| 39 | `Cmovb` | 3442 | 97.301940% | `Movss` | 3743 | 97.962513% |
| 40 | `Jl` | 3228 | 97.412682% | `Movsx` | 3544 | 98.039421% |
| 41 | `Movsx` | 3206 | 97.522670% | `Jl` | 3450 | 98.114288% |
| 42 | `Movdqa` | 2838 | 97.620033% | `Movdqu` | 3400 | 98.188071% |
| 43 | `Jg` | 2828 | 97.717052% | `Setne` | 3218 | 98.257904% |
| 44 | `Cmove` | 2444 | 97.800898% | `Movdqa` | 3113 | 98.325459% |
| 45 | `Setne` | 2397 | 97.883132% | `Jg` | 3064 | 98.391950% |
| 46 | `Cmova` | 2274 | 97.961145% | `Cmove` | 2840 | 98.453580% |
| 47 | `Cmovne` | 2208 | 98.036895% | `Sete` | 2566 | 98.509264% |
| 48 | `Movdqu` | 2177 | 98.111581% | `Cmovne` | 2379 | 98.560891% |
| 49 | `Mulss` | 1753 | 98.171721% | `Cmova` | 2343 | 98.611736% |
| 50 | `Mulsd` | 1738 | 98.231346% | `Vmovdqu` | 2333 | 98.662364% |
| 51 | `Addsd` | 1723 | 98.290457% | `Addss` | 2033 | 98.706481% |
| 52 | `Addss` | 1656 | 98.347269% | `Mulss` | 2011 | 98.750122% |
| 53 | `Jns` | 1656 | 98.404081% | `Mulsd` | 1831 | 98.789856% |
| 54 | `Bt` | 1642 | 98.460413% | `Jns` | 1823 | 98.829416% |
| 55 | `Cmovae` | 1544 | 98.513382% | `Bt` | 1801 | 98.868499% |
| 56 | `Neg` | 1277 | 98.557192% | `Addsd` | 1767 | 98.906845% |
| 57 | `Sete` | 1159 | 98.596954% | `Cmovae` | 1743 | 98.944669% |
| 58 | `Js` | 1127 | 98.635618% | `Neg` | 1429 | 98.975679% |
| 59 | `Movd` | 1082 | 98.672738% | `Movd` | 1259 | 99.003001% |
| 60 | `Vmovdqu` | 1043 | 98.708520% | `Js` | 1255 | 99.030235% |
| 61 | `Adc` | 961 | 98.741488% | `Not` | 1032 | 99.052630% |
| 62 | `Vmovsd` | 905 | 98.772536% | `Adc` | 998 | 99.074288% |
| 63 | `Cdqe` | 889 | 98.803035% | `Cmovge` | 955 | 99.095012% |
| 64 | `Sbb` | 836 | 98.831715% | `Cdqe` | 927 | 99.115129% |
| 65 | `Addps` | 796 | 98.859024% | `Vzeroupper` | 920 | 99.135093% |
| 66 | `Cdq` | 775 | 98.885611% | `Sbb` | 919 | 99.155036% |
| 67 | `Not` | 767 | 98.911925% | `Vmovsd` | 909 | 99.174763% |
| 68 | `Vmovaps` | 765 | 98.938169% | `Cdq` | 838 | 99.192948% |
| 69 | `Subss` | 761 | 98.964277% | `Addps` | 802 | 99.210352% |
| 70 | `Mulps` | 745 | 98.989836% | `Movq` | 794 | 99.227582% |
| 71 | `Cmovge` | 736 | 99.015085% | `Subss` | 780 | 99.244509% |
| 72 | `Vaddsd` | 682 | 99.038483% | `Vmovaps` | 765 | 99.261110% |
| 73 | `Cmovbe` | 681 | 99.061846% | `Mulps` | 750 | 99.277386% |
| 74 | `Xchg` | 666 | 99.084694% | `Xchg` | 740 | 99.293444% |
| 75 | `Vmulpd` | 636 | 99.106513% | `Cmovbe` | 736 | 99.309416% |
| 76 | `Movq` | 624 | 99.127921% | `Vaddsd` | 684 | 99.324259% |
| 77 | `Subsd` | 606 | 99.148710% | `Cmovl` | 666 | 99.338712% |
| 78 | `Vmovupd` | 580 | 99.168608% | `Vmovupd` | 657 | 99.352969% |
| 79 | `Cmovl` | 567 | 99.188060% | `Vmulpd` | 636 | 99.366771% |
| 80 | `Vaddpd` | 564 | 99.207409% | `Subsd` | 624 | 99.380312% |
| 81 | `Vmulsd` | 548 | 99.226210% | `Bts` | 600 | 99.393333% |
| 82 | `Cmovs` | 505 | 99.243535% | `Cmovs` | 569 | 99.405681% |
| 83 | `Bts` | 502 | 99.260757% | `Vaddpd` | 564 | 99.417920% |
| 84 | `Shufps` | 497 | 99.277807% | `Div` | 553 | 99.429920% |
| 85 | `Div` | 491 | 99.294652% | `Vmulsd` | 552 | 99.441899% |
| 86 | `Cmovns` | 468 | 99.310707% | `Shufps` | 537 | 99.453553% |
| 87 | `Idiv` | 434 | 99.325596% | `Cmovns` | 502 | 99.464446% |
| 88 | `Cmovg` | 426 | 99.340211% | `Idiv` | 482 | 99.474906% |
| 89 | `Vzeroupper` | 417 | 99.354517% | `Setb` | 467 | 99.485040% |
| 90 | `Vmovq` | 387 | 99.367794% | `Vpshufd` | 448 | 99.494762% |
| 91 | `Vpmovmskb` | 369 | 99.380453% | `Cmovg` | 447 | 99.504463% |
| 92 | `Vpshufd` | 367 | 99.393044% | `Vpmovmskb` | 444 | 99.514098% |
| 93 | `Cmovle` | 349 | 99.405017% | `Pshufd` | 424 | 99.523299% |
| 94 | `Mul` | 348 | 99.416956% | `Vpblendvb` | 422 | 99.532457% |
| 95 | `Setae` | 337 | 99.428517% | `Vmovq` | 404 | 99.541224% |
| 96 | `Ror` | 321 | 99.439529% | `Cmovle` | 386 | 99.549600% |
| 97 | `Comiss` | 297 | 99.449719% | `Setae` | 385 | 99.557955% |
| 98 | `Cvtdq2pd` | 254 | 99.458432% | `Mul` | 382 | 99.566245% |
| 99 | `Comisd` | 252 | 99.467078% | `Ror` | 374 | 99.574361% |
| 100 | `Vmovd` | 252 | 99.475723% | `Comiss` | 360 | 99.582173% |
| 101 | `Cvtsi2ss` | 226 | 99.483476% | `Pshufb` | 359 | 99.589964% |
| 102 | `Subps` | 222 | 99.491093% | `Seta` | 313 | 99.596756% |
| 103 | `Andps` | 220 | 99.498640% | `Cvtsi2ss` | 297 | 99.603201% |
| 104 | `Pshufb` | 217 | 99.506085% | `Comisd` | 281 | 99.609299% |
| 105 | `Vpxor` | 215 | 99.513461% | `Vmovd` | 279 | 99.615354% |
| 106 | `Setb` | 214 | 99.520802% | `Cvtdq2pd` | 277 | 99.621365% |
| 107 | `Vpblendvb` | 212 | 99.528075% | `Andps` | 261 | 99.627029% |
| 108 | `Vpor` | 210 | 99.535280% | `Psrldq` | 256 | 99.632584% |
| 109 | `Pshufd` | 208 | 99.542416% | `Pmovmskb` | 255 | 99.638118% |
| 110 | `Cqo` | 207 | 99.549517% | `Vpxor` | 253 | 99.643608% |
| 111 | `Vpcmpeqd` | 204 | 99.556516% | `Bsr` | 238 | 99.648773% |
| 112 | `Psrldq` | 203 | 99.563480% | `Vpcmpeqd` | 237 | 99.653916% |
| 113 | `Vsubpd` | 196 | 99.570204% | `Cqo` | 236 | 99.659037% |
| 114 | `Pmovmskb` | 179 | 99.576345% | `Pblendvb` | 229 | 99.664007% |
| 115 | `Divsd` | 171 | 99.582212% | `Subps` | 224 | 99.668868% |
| 116 | `Cvtsd2si` | 169 | 99.588009% | `Vpand` | 222 | 99.673685% |
| 117 | `Bsr` | 166 | 99.593704% | `Vpor` | 218 | 99.678416% |
| 118 | `Rol` | 163 | 99.599296% | `Vpmaskmovd` | 215 | 99.683082% |
| 119 | `Seta` | 160 | 99.604785% | `Vpermq` | 200 | 99.687422% |
| 120 | `Cvttsd2si` | 156 | 99.610137% | `Vsubpd` | 196 | 99.691675% |
| 121 | `Btr` | 154 | 99.615421% | `Btr` | 195 | 99.695907% |
| 122 | `Movapd` | 152 | 99.620635% | `Rol` | 184 | 99.699900% |
| 123 | `Vsubsd` | 152 | 99.625850% | `Divsd` | 180 | 99.703806% |
| 124 | `Cvtdq2ps` | 151 | 99.631030% | `Divss` | 177 | 99.707647% |
| 125 | `Cvtsi2sd` | 150 | 99.636176% | `Cvtsi2sd` | 176 | 99.711466% |
| 126 | `Punpcklbw` | 149 | 99.641288% | `Punpcklbw` | 172 | 99.715199% |
| 127 | `Vperm2f128` | 148 | 99.646365% | `Cvtsd2si` | 171 | 99.718910% |
| 128 | `Vfmadd213sd` | 147 | 99.651408% | `Tzcnt` | 171 | 99.722621% |
| 129 | `Cvtps2pd` | 144 | 99.656349% | `Cvttsd2si` | 163 | 99.726158% |
| 130 | `Vpmaskmovd` | 142 | 99.661220% | `Vperm2f128` | 161 | 99.729652% |
| 131 | `Divss` | 139 | 99.665989% | `Paddd` | 160 | 99.733124% |
| 132 | `Vpermq` | 139 | 99.670757% | `Cvtdq2ps` | 155 | 99.736487% |
| 133 | `Vpshufb` | 138 | 99.675492% | `Vinsertf128` | 155 | 99.739851% |
| 134 | `Vinsertf128` | 136 | 99.680157% | `Vpshufb` | 155 | 99.743215% |
| 135 | `Tzcnt` | 131 | 99.684652% | `Movapd` | 153 | 99.746535% |
| 136 | `Vpand` | 130 | 99.689112% | `Vsubsd` | 152 | 99.749833% |
| 137 | `Jp` | 121 | 99.693263% | `Setbe` | 151 | 99.753110% |
| 138 | `Vmovdqa` | 120 | 99.697380% | `Vfmadd213sd` | 147 | 99.756300% |
| 139 | `Psubw` | 119 | 99.701462% | `Bsf` | 146 | 99.759468% |
| 140 | `Cwde` | 113 | 99.705339% | `Vpcmpeqq` | 146 | 99.762637% |
| 141 | `Vpcmpeqq` | 108 | 99.709044% | `Cvtps2pd` | 145 | 99.765783% |
| 142 | `Vpinsrd` | 108 | 99.712749% | `Vmovups` | 140 | 99.768822% |
| 143 | `Stosd` | 107 | 99.716420% | `Psubw` | 139 | 99.771838% |
| 144 | `Pblendvb` | 106 | 99.720056% | `Jp` | 133 | 99.774724% |
| 145 | `Cvttss2si` | 102 | 99.723556% | `Cwde` | 122 | 99.777372% |
| 146 | `Bsf` | 101 | 99.727021% | `Pcmpeqb` | 121 | 99.779997% |
| 147 | `Vextractf128` | 100 | 99.730451% | `Psrlw` | 121 | 99.782623% |
| 148 | `Paddd` | 99 | 99.733848% | `Vmovdqa` | 120 | 99.785227% |
| 149 | `Vpsrldq` | 98 | 99.737210% | `Setl` | 115 | 99.787723% |
| 150 | `Out` | 95 | 99.740469% | `Stosd` | 108 | 99.790067% |
| 151 | `Vxorps` | 95 | 99.743728% | `Vpinsrd` | 108 | 99.792410% |
| 152 | `Cvtpd2ps` | 94 | 99.746953% | `Cvttss2si` | 107 | 99.794732% |
| 153 | `Psrlw` | 92 | 99.750109% | `Vxorps` | 103 | 99.796967% |
| 154 | `Ucomisd` | 87 | 99.753094% | `Vextractf128` | 100 | 99.799138% |
| 155 | `Vxorpd` | 85 | 99.756010% | `Pmullw` | 98 | 99.801264% |
| 156 | `Lahf` | 84 | 99.758892% | `Vpsrldq` | 98 | 99.803391% |
| 157 | `Vbroadcasti128` | 84 | 99.761773% | `Cvtpd2ps` | 96 | 99.805474% |
| 158 | `Vhaddpd` | 84 | 99.764655% | `Out` | 96 | 99.807557% |
| 159 | `Retf` | 81 | 99.767434% | `Ucomisd` | 96 | 99.809641% |
| 160 | `Bswap` | 80 | 99.770179% | `Outsd` | 95 | 99.811702% |
| 161 | `Pcmpeqb` | 79 | 99.772889% | `Pcmpeqd` | 94 | 99.813742% |
| 162 | `Xadd` | 79 | 99.775599% | `Pcmpgtw` | 91 | 99.815717% |
| 163 | `Outsd` | 77 | 99.778241% | `Setg` | 89 | 99.817648% |
| 164 | `Pcmpeqd` | 77 | 99.780882% | `Packuswb` | 88 | 99.819558% |
| 165 | `Cmpsd` | 76 | 99.783490% | `Vpmaxsb` | 88 | 99.821468% |
| 166 | `Pmullw` | 76 | 99.786097% | `Vpminsb` | 88 | 99.823377% |
| 167 | `Vmovss` | 76 | 99.788704% | `Bswap` | 87 | 99.825265% |
| 168 | `Vshufpd` | 76 | 99.791312% | `Vpcmpgtq` | 87 | 99.827153% |
| 169 | `Packuswb` | 74 | 99.793850% | `Lahf` | 86 | 99.829020% |
| 170 | `Vmovups` | 74 | 99.796389% | `Retf` | 86 | 99.830886% |
| 171 | `Orps` | 73 | 99.798893% | `Vhaddpd` | 86 | 99.832752% |
| 172 | `Setge` | 73 | 99.801398% | `Punpcklwd` | 85 | 99.834597% |
| 173 | `Vpmaxsb` | 72 | 99.803868% | `Vxorpd` | 85 | 99.836441% |
| 174 | `Vpminsb` | 72 | 99.806338% | `Vbroadcasti128` | 84 | 99.838264% |
| 175 | `Punpcklwd` | 70 | 99.808739% | `Vshufpd` | 84 | 99.840087% |
| 176 | `Setg` | 67 | 99.811038% | `Punpcklqdq` | 83 | 99.841888% |
| 177 | `Vfmadd231sd` | 67 | 99.813337% | `Orps` | 82 | 99.843668% |
| 178 | `Stosq` | 66 | 99.815601% | `Xadd` | 81 | 99.845425% |
| 179 | `Pcmpgtw` | 65 | 99.817831% | `Cmpsd` | 77 | 99.847096% |
| 180 | `Vcvtsi2sd` | 65 | 99.820061% | `Setge` | 76 | 99.848746% |
| 181 | `In` | 64 | 99.822256% | `Vmovss` | 76 | 99.850395% |
| 182 | `Jnp` | 63 | 99.824418% | `Vpmaxsw` | 76 | 99.852044% |
| 183 | `Paddw` | 61 | 99.826510% | `Vpminsw` | 76 | 99.853693% |
| 184 | `Pslldq` | 61 | 99.828603% | `In` | 74 | 99.855299% |
| 185 | `Vpmaxsw` | 60 | 99.830662% | `Lzcnt` | 74 | 99.856905% |
| 186 | `Vpminsw` | 60 | 99.832720% | `Paddw` | 74 | 99.858511% |
| 187 | `Enter` | 59 | 99.834744% | `Pmaxsb` | 71 | 99.860052% |
| 188 | `Lzcnt` | 58 | 99.836734% | `Pminsb` | 71 | 99.861592% |
| 189 | `Movhlps` | 57 | 99.838689% | `Vpmaxsd` | 69 | 99.863090% |
| 190 | `Punpcklqdq` | 56 | 99.840610% | `Vpminsd` | 69 | 99.864587% |
| 191 | `Jno` | 55 | 99.842497% | `Enter` | 67 | 99.866041% |
| 192 | `Maxss` | 55 | 99.844384% | `Pcmpeqw` | 67 | 99.867495% |
| 193 | `Vdivsd` | 54 | 99.846237% | `Vfmadd231sd` | 67 | 99.868949% |
| 194 | `Vpminub` | 54 | 99.848089% | `Jnp` | 66 | 99.870381% |
| 195 | `Setbe` | 53 | 99.849908% | `Stosq` | 66 | 99.871813% |
| 196 | `Movsb` | 52 | 99.851692% | `Vcvtsi2sd` | 65 | 99.873224% |
| 197 | `Paddq` | 51 | 99.853441% | `Pminsw` | 64 | 99.874613% |
| 198 | `Vpcmpgtq` | 51 | 99.855191% | `Pcmpgtq` | 62 | 99.875958% |
| 199 | `Cvtsd2ss` | 50 | 99.856906% | `Maxss` | 61 | 99.877282% |
| 200 | `Pcmpeqw` | 49 | 99.858587% | `Pmaxsw` | 61 | 99.878606% |
| 201 | `Vptest` | 49 | 99.860268% | `Pslldq` | 61 | 99.879930% |
| 202 | `Ptest` | 48 | 99.861915% | `Vpcmpeqb` | 61 | 99.881253% |
| 203 | `Unpckhpd` | 48 | 99.863562% | `Vpcmpeqw` | 60 | 99.882555% |
| 204 | `Vpunpcklqdq` | 48 | 99.865208% | `Movhlps` | 59 | 99.883836% |
| 205 | `Punpckldq` | 47 | 99.866821% | `Pmaxsd` | 58 | 99.885094% |
| 206 | `Pcmpestri` | 46 | 99.868399% | `Ptest` | 58 | 99.886353% |
| 207 | `Cvtss2si` | 45 | 99.869943% | `Vpminub` | 58 | 99.887612% |
| 208 | `Jo` | 45 | 99.871487% | `Vpcmpgtd` | 57 | 99.888849% |
| 209 | `Vbroadcastsd` | 45 | 99.873030% | `Paddq` | 56 | 99.890064% |
| 210 | `Vpcmpeqw` | 45 | 99.874574% | `Vptest` | 56 | 99.891279% |
| 211 | `Andnps` | 44 | 99.876084% | `Vpunpcklqdq` | 56 | 99.892494% |
| 212 | `Pclmulqdq` | 44 | 99.877593% | `Jno` | 55 | 99.893688% |
| 213 | `Vpminuw` | 44 | 99.879103% | `Pcmpeqq` | 55 | 99.894881% |
| 214 | `Leave` | 43 | 99.880578% | `Vpminud` | 55 | 99.896075% |
| 215 | `Minss` | 43 | 99.882053% | `Vdivsd` | 54 | 99.897247% |
| 216 | `Vmovddup` | 42 | 99.883494% | `Vpermd` | 54 | 99.898419% |
| 217 | `Vpcmpeqb` | 41 | 99.884901% | `Andnps` | 52 | 99.899547% |
| 218 | `Xlatb` | 40 | 99.886273% | `Movsb` | 52 | 99.900676% |
| 219 | `Pcmpeqq` | 39 | 99.887611% | `Pclmulqdq` | 52 | 99.901804% |
| 220 | `Insb` | 38 | 99.888915% | `Vmaxps` | 52 | 99.902932% |
| 221 | `Vpsllvd` | 38 | 99.890218% | `Vminps` | 52 | 99.904061% |
| 222 | `Psubb` | 37 | 99.891488% | `Vpcmpgtb` | 52 | 99.905189% |
| 223 | `Vpermd` | 36 | 99.892723% | `Vpcmpgtw` | 52 | 99.906318% |
| 224 | `Vpsubq` | 35 | 99.893923% | `Minss` | 51 | 99.907424% |
| 225 | `Pcmpestrm` | 34 | 99.895090% | `Pminub` | 51 | 99.908531% |
| 226 | `Psrad` | 34 | 99.896256% | `Vpandn` | 51 | 99.909638% |
| 227 | `Scasd` | 34 | 99.897423% | `Cvtsd2ss` | 50 | 99.910723% |
| 228 | `Stosb` | 34 | 99.898589% | `Cvtss2si` | 50 | 99.911808% |
| 229 | `Vaddss` | 34 | 99.899755% | `Pcmpestri` | 50 | 99.912893% |
| 230 | `Vpmaxub` | 34 | 99.900922% | `Psubb` | 49 | 99.913956% |
| 231 | `Vcomisd` | 33 | 99.902054% | `Pminsd` | 48 | 99.914998% |
| 232 | `Vmovapd` | 33 | 99.903186% | `Unpckhpd` | 48 | 99.916040% |
| 233 | `Cmpsb` | 32 | 99.904284% | `Vpminuw` | 48 | 99.917081% |
| 234 | `Lodsd` | 32 | 99.905382% | `Punpckldq` | 47 | 99.918101% |
| 235 | `Psubd` | 32 | 99.906480% | `Pcmpestrm` | 46 | 99.919099% |
| 236 | `Vmulss` | 32 | 99.907577% | `Jo` | 45 | 99.920076% |
| 237 | `Cpuid` | 31 | 99.908641% | `Vbroadcastsd` | 45 | 99.921053% |
| 238 | `Outsb` | 31 | 99.909704% | `Leave` | 44 | 99.922007% |
| 239 | `Stosw` | 31 | 99.910768% | `Cmpsb` | 43 | 99.922941% |
| 240 | `Vfnmadd231sd` | 31 | 99.911831% | `Vshufps` | 43 | 99.923874% |
| 241 | `Vpcmpgtd` | 31 | 99.912895% | `Minps` | 42 | 99.924785% |
| 242 | `Addpd` | 30 | 99.913924% | `Psubq` | 42 | 99.925697% |
| 243 | `Sahf` | 30 | 99.914953% | `Scasd` | 42 | 99.926608% |
| 244 | `Vmaxps` | 30 | 99.915983% | `Vmaxpd` | 42 | 99.927519% |
| 245 | `Vminps` | 30 | 99.917012% | `Vminpd` | 42 | 99.928431% |
| 246 | `Vmovntdq` | 30 | 99.918041% | `Vmovddup` | 42 | 99.929342% |
| 247 | `Vpandn` | 30 | 99.919070% | `Psubd` | 41 | 99.930232% |
| 248 | `Setl` | 29 | 99.920065% | `Xlatb` | 41 | 99.931122% |
| 249 | `Vpbroadcastd` | 28 | 99.921026% | `Pminud` | 40 | 99.931990% |
| 250 | `Vpmaxuw` | 28 | 99.921986% | `Pminuw` | 40 | 99.932858% |
| 251 | `Vpsubd` | 28 | 99.922947% | `Psrad` | 39 | 99.933704% |
| 252 | `Vpminud` | 27 | 99.923873% | `Vpsllvd` | 39 | 99.934550% |
| 253 | `Vshufps` | 27 | 99.924799% | `Vpsubq` | 39 | 99.935397% |
| 254 | `Iretd` | 27 | 99.925726% | `Insb` | 38 | 99.936221% |
| 255 | `Cvtss2sd` | 26 | 99.926618% | `Vpmaxub` | 38 | 99.937046% |
| 256 | `Insd` | 26 | 99.927510% | `Maxps` | 37 | 99.937849% |
| 257 | `Vmovmskps` | 26 | 99.928402% | `Pmaxub` | 37 | 99.938652% |
| 258 | `Vpcmpgtw` | 26 | 99.929294% | `Vpmaxud` | 37 | 99.939455% |
| 259 | `Mulpd` | 25 | 99.930151% | `Pcmpgtd` | 36 | 99.940236% |
| 260 | `Vblendvpd` | 25 | 99.931009% | `Pcmpgtb` | 35 | 99.940996% |
| 261 | `Pminub` | 24 | 99.931832% | `Stosb` | 34 | 99.941733% |
| 262 | `Sqrtsd` | 24 | 99.932656% | `Vaddss` | 34 | 99.942471% |
| 263 | `Ucomiss` | 24 | 99.933479% | `Vpbroadcastd` | 34 | 99.943209% |
| 264 | `Vmaxpd` | 24 | 99.934302% | `Vcomisd` | 33 | 99.943925% |
| 265 | `Vminpd` | 24 | 99.935126% | `Vmovapd` | 33 | 99.944641% |
| 266 | `Wait` | 23 | 99.935915% | `Lodsd` | 32 | 99.945336% |
| 267 | `Lodsb` | 22 | 99.936670% | `Vmulss` | 32 | 99.946030% |
| 268 | `Pmaxsd` | 22 | 99.937424% | `Vpmaxuw` | 32 | 99.946725% |
| 269 | `Pminsw` | 22 | 99.938179% | `Cpuid` | 31 | 99.947397% |
| 270 | `Vcvtsd2ss` | 22 | 99.938934% | `Outsb` | 31 | 99.948070% |
| 271 | `Vcvtss2sd` | 22 | 99.939689% | `Sahf` | 31 | 99.948743% |
| 272 | `Vpcmpgtb` | 22 | 99.940443% | `Stosw` | 31 | 99.949415% |
| 273 | `Vpsrld` | 22 | 99.941198% | `Vfnmadd231sd` | 31 | 99.950088% |
| 274 | `Scasb` | 21 | 99.941919% | `Vpsubd` | 31 | 99.950761% |
| 275 | `Vpmovzxbd` | 21 | 99.942639% | `Addpd` | 30 | 99.951412% |
| 276 | `Vsubss` | 21 | 99.943359% | `Setle` | 30 | 99.952063% |
| 277 | `Minps` | 20 | 99.944046% | `Ucomiss` | 30 | 99.952714% |
| 278 | `Pcmpgtq` | 20 | 99.944732% | `Vcmppd` | 30 | 99.953365% |
| 279 | `Pmaxsb` | 20 | 99.945418% | `Vcmpps` | 30 | 99.954016% |
| 280 | `Pminsb` | 20 | 99.946104% | `Vmovntdq` | 30 | 99.954667% |
| 281 | `Psubq` | 20 | 99.946790% | `Pshuflw` | 29 | 99.955296% |
| 282 | `Rcl` | 20 | 99.947476% | `Vmovmskps` | 29 | 99.955926% |
| 283 | `Setle` | 20 | 99.948162% | `Pmaxud` | 28 | 99.956533% |
| 284 | `Vpmaxsd` | 20 | 99.948849% | `Pmaxuw` | 28 | 99.957141% |
| 285 | `Vpminsd` | 20 | 99.949535% | `Vpmovzxbd` | 28 | 99.957749% |
| 286 | `Vunpckhpd` | 20 | 99.950221% | `Iretd` | 28 | 99.958356% |
| 287 | `Hlt` | 19 | 99.950873% | `Cvtss2sd` | 27 | 99.958942% |
| 288 | `Loop` | 19 | 99.951524% | `Sqrtsd` | 27 | 99.959528% |
| 289 | `Pmaxsw` | 19 | 99.952176% | `Insd` | 26 | 99.960092% |
| 290 | `Loopne` | 18 | 99.952794% | `Maxpd` | 26 | 99.960656% |
| 291 | `Pminud` | 18 | 99.953411% | `Minpd` | 26 | 99.961221% |
| 292 | `Pminuw` | 18 | 99.954029% | `Vblendvpd` | 26 | 99.961785% |
| 293 | `Pshuflw` | 18 | 99.954646% | `Mulpd` | 25 | 99.962327% |
| 294 | `Vpsubw` | 18 | 99.955264% | `Paddb` | 24 | 99.962848% |
| 295 | `Phaddw` | 17 | 99.955847% | `Phaddw` | 24 | 99.963369% |
| 296 | `Pshufhw` | 17 | 99.956430% | `Lodsb` | 23 | 99.963868% |
| 297 | `Vcmppd` | 17 | 99.957014% | `Vpsrld` | 23 | 99.964367% |
| 298 | `Vcmpps` | 17 | 99.957597% | `Wait` | 23 | 99.964866% |
| 299 | `Vunpcklpd` | 17 | 99.958180% | `Cmpps` | 22 | 99.965344% |
| 300 | `Pcmpgtd` | 16 | 99.958729% | `Rcl` | 22 | 99.965821% |
| 301 | `Str` | 16 | 99.959278% | `Shufpd` | 22 | 99.966299% |
| 302 | `Vfnmadd213sd` | 16 | 99.959827% | `Vcvtsd2ss` | 22 | 99.966776% |
| 303 | `Clc` | 15 | 99.960341% | `Vcvtss2sd` | 22 | 99.967254% |
| 304 | `Fstp` | 15 | 99.960856% | `Vunpckhpd` | 22 | 99.967731% |
| 305 | `Jrcxz` | 15 | 99.961371% | `Loope` | 21 | 99.968187% |
| 306 | `Maxps` | 15 | 99.961885% | `Sal` | 21 | 99.968642% |
| 307 | `Subpd` | 15 | 99.962400% | `Scasb` | 21 | 99.969098% |
| 308 | `Vucomisd` | 15 | 99.962914% | `Vpsubb` | 21 | 99.969554% |
| 309 | `Popfq` | 15 | 99.963429% | `Vpsubw` | 21 | 99.970010% |
| 310 | `Int1` | 14 | 99.963909% | `Vsubss` | 21 | 99.970465% |
| 311 | `Vmaskmovpd` | 14 | 99.964390% | `Loopne` | 20 | 99.970899% |
| 312 | `Vmaskmovps` | 14 | 99.964870% | `Pshufhw` | 20 | 99.971333% |
| 313 | `Vpaddq` | 14 | 99.965350% | `Stmxcsr` | 20 | 99.971767% |
| 314 | `Vpsubb` | 14 | 99.965830% | `Vpbroadcastq` | 20 | 99.972201% |
| 315 | `Cld` | 13 | 99.966276% | `Vpermpd` | 20 | 99.972635% |
| 316 | `Loope` | 13 | 99.966722% | `Cmppd` | 19 | 99.973048% |
| 317 | `Paddb` | 13 | 99.967168% | `Hlt` | 19 | 99.973460% |
| 318 | `Pcmpgtb` | 13 | 99.967614% | `Loop` | 19 | 99.973872% |
| 319 | `Andpd` | 12 | 99.968026% | `Vunpcklpd` | 19 | 99.974285% |
| 320 | `Cmc` | 12 | 99.968438% | `Popfq` | 19 | 99.974697% |
| 321 | `Cmpps` | 12 | 99.968849% | `Ldmxcsr` | 18 | 99.975087% |
| 322 | `Fimul` | 12 | 99.969261% | `Str` | 18 | 99.975478% |
| 323 | `Pextrw` | 12 | 99.969673% | `Vpaddq` | 18 | 99.975869% |
| 324 | `Pminsd` | 12 | 99.970084% | `Clc` | 17 | 99.976238% |
| 325 | `Pmovsxwd` | 12 | 99.970496% | `Btc` | 16 | 99.976585% |
| 326 | `Stc` | 12 | 99.970908% | `Psubusw` | 16 | 99.976932% |
| 327 | `Unpcklps` | 12 | 99.971319% | `Unpcklps` | 16 | 99.977279% |
| 328 | `Vandpd` | 12 | 99.971731% | `Vfnmadd213sd` | 16 | 99.977626% |
| 329 | `Vfmsub213sd` | 12 | 99.972143% | `Cmpxchg` | 15 | 99.977952% |
| 330 | `Vpermpd` | 12 | 99.972555% | `Fstp` | 15 | 99.978278% |
| 331 | `Xorpd` | 12 | 99.972966% | `Int1` | 15 | 99.978603% |
| 332 | `Fisttp` | 11 | 99.973344% | `Jrcxz` | 15 | 99.978929% |
| 333 | `Ldmxcsr` | 11 | 99.973721% | `Subpd` | 15 | 99.979254% |
| 334 | `Pand` | 11 | 99.974098% | `Vmaskmovpd` | 15 | 99.979580% |
| 335 | `Sal` | 11 | 99.974476% | `Vmaskmovps` | 15 | 99.979905% |
| 336 | `Unpckhps` | 11 | 99.974853% | `Vucomisd` | 15 | 99.980231% |
| 337 | `Unpcklpd` | 11 | 99.975230% | `Vpbroadcastw` | 14 | 99.980534% |
| 338 | `Vblendvps` | 11 | 99.975608% | `Vpunpcklwd` | 14 | 99.980838% |
| 339 | `Vpbroadcastq` | 11 | 99.975985% | `Andpd` | 13 | 99.981120% |
| 340 | `Vpbroadcastw` | 11 | 99.976363% | `Cld` | 13 | 99.981402% |
| 341 | `Vpunpcklwd` | 11 | 99.976740% | `Fimul` | 13 | 99.981685% |
| 342 | `Vucomiss` | 11 | 99.977117% | `Unpckhps` | 13 | 99.981967% |
| 343 | `Fcom` | 10 | 99.977460% | `Cmc` | 12 | 99.982227% |
| 344 | `Ltr` | 10 | 99.977803% | `Maxsd` | 12 | 99.982487% |
| 345 | `Maxpd` | 10 | 99.978147% | `Minsd` | 12 | 99.982748% |
| 346 | `Minpd` | 10 | 99.978490% | `Pextrw` | 12 | 99.983008% |
| 347 | `Pmaxub` | 10 | 99.978833% | `Pmovsxwd` | 12 | 99.983269% |
| 348 | `Shufpd` | 10 | 99.979176% | `Stc` | 12 | 99.983529% |
| 349 | `Vcvtdq2pd` | 10 | 99.979519% | `Vandpd` | 12 | 99.983790% |
| 350 | `Vdivss` | 10 | 99.979862% | `Vblendvps` | 12 | 99.984050% |
| 351 | `Vfmadd213ss` | 10 | 99.980205% | `Vfmsub213sd` | 12 | 99.984310% |
| 352 | `Cmppd` | 9 | 99.980514% | `Vphaddd` | 12 | 99.984571% |
| 353 | `Por` | 9 | 99.980822% | `Xorpd` | 12 | 99.984831% |
| 354 | `Pslld` | 9 | 99.981131% | `Fisttp` | 11 | 99.985070% |
| 355 | `Rcr` | 9 | 99.981440% | `Pand` | 11 | 99.985309% |
| 356 | `Sti` | 9 | 99.981749% | `Setp` | 11 | 99.985547% |
| 357 | `Vcvttsd2si` | 9 | 99.982058% | `Unpcklpd` | 11 | 99.985786% |
| 358 | `Vpaddd` | 9 | 99.982366% | `Vpaddd` | 11 | 99.986025% |
| 359 | `Vpmaxud` | 9 | 99.982675% | `Vpbroadcastb` | 11 | 99.986263% |
| 360 | `Vpmovzxwd` | 9 | 99.982984% | `Vucomiss` | 11 | 99.986502% |
| 361 | `Pushfq` | 9 | 99.983293% | `Fcom` | 10 | 99.986719% |
| 362 | `Btc` | 8 | 99.983567% | `Fiadd` | 10 | 99.986936% |
| 363 | `Cmpxchg` | 8 | 99.983841% | `Ltr` | 10 | 99.987153% |
| 364 | `Fsubr` | 8 | 99.984116% | `Vcvtdq2pd` | 10 | 99.987370% |
| 365 | `Maxsd` | 8 | 99.984390% | `Vdivss` | 10 | 99.987587% |
| 366 | `Minsd` | 8 | 99.984665% | `Vfmadd213ss` | 10 | 99.987804% |
| 367 | `Psubusw` | 8 | 99.984939% | `Vpmovzxwd` | 10 | 99.988021% |
| 368 | `Setp` | 8 | 99.985214% | `Ficomp` | 9 | 99.988216% |
| 369 | `Vcomiss` | 8 | 99.985488% | `Fsubr` | 9 | 99.988412% |
| 370 | `Vfmsub213ss` | 8 | 99.985763% | `Movmskpd` | 9 | 99.988607% |
| 371 | `Vfnmadd213ss` | 8 | 99.986037% | `Movmskps` | 9 | 99.988802% |
| 372 | `Vpbroadcastb` | 8 | 99.986312% | `Packsswb` | 9 | 99.988998% |
| 373 | `Cvttpd2dq` | 7 | 99.986552% | `Popcnt` | 9 | 99.989193% |
| 374 | `Ficom` | 7 | 99.986792% | `Por` | 9 | 99.989388% |
| 375 | `Fsub` | 7 | 99.987032% | `Pslld` | 9 | 99.989584% |
| 376 | `Psrlq` | 7 | 99.987272% | `Rcr` | 9 | 99.989779% |
| 377 | `Vfmadd231ss` | 7 | 99.987512% | `Roundsd` | 9 | 99.989974% |
| 378 | `Fdiv` | 6 | 99.987718% | `Roundss` | 9 | 99.990170% |
| 379 | `Fmul` | 6 | 99.987924% | `Sti` | 9 | 99.990365% |
| 380 | `Fnsave` | 6 | 99.988130% | `Vblendpd` | 9 | 99.990560% |
| 381 | `Movmskpd` | 6 | 99.988336% | `Vcvttsd2si` | 9 | 99.990755% |
| 382 | `Movmskps` | 6 | 99.988542% | `Vmovmskpd` | 9 | 99.990951% |
| 383 | `Packsswb` | 6 | 99.988747% | `Pushfq` | 9 | 99.991146% |
| 384 | `Pinsrd` | 6 | 99.988953% | `Fistp` | 8 | 99.991320% |
| 385 | `Pmaxud` | 6 | 99.989159% | `Phaddd` | 8 | 99.991493% |
| 386 | `Pmaxuw` | 6 | 99.989365% | `Pinsrd` | 8 | 99.991667% |
| 387 | `Psrld` | 6 | 99.989571% | `Vcomiss` | 8 | 99.991841% |
| 388 | `Stmxcsr` | 6 | 99.989777% | `Vfmsub213ss` | 8 | 99.992014% |
| 389 | `Vcmpsd` | 6 | 99.989982% | `Vfnmadd213ss` | 8 | 99.992188% |
| 390 | `Vmovmskpd` | 6 | 99.990188% | `Cli` | 7 | 99.992340% |
| 391 | `Vpaddb` | 6 | 99.990394% | `Cvttpd2dq` | 7 | 99.992492% |
| 392 | `Vpaddw` | 6 | 99.990600% | `Ficom` | 7 | 99.992643% |
| 393 | `Vphaddd` | 6 | 99.990806% | `Fmul` | 7 | 99.992795% |
| 394 | `Cli` | 5 | 99.990977% | `Fsub` | 7 | 99.992947% |
| 395 | `Fistp` | 5 | 99.991149% | `Psrlq` | 7 | 99.993099% |
| 396 | `Packssdw` | 5 | 99.991320% | `Std` | 7 | 99.993251% |
| 397 | `Pxor` | 5 | 99.991492% | `Vfmadd231ss` | 7 | 99.993403% |
| 398 | `Sqrtss` | 5 | 99.991663% | `Vpaddb` | 7 | 99.993555% |
| 399 | `Std` | 5 | 99.991835% | `Vpaddw` | 7 | 99.993707% |
| 400 | `Vblendpd` | 5 | 99.992007% | `Fdiv` | 6 | 99.993837% |
| 401 | `Vpsrlq` | 5 | 99.992178% | `Fnsave` | 6 | 99.993967% |
| 402 | `Xgetbv` | 5 | 99.992350% | `Pextrq` | 6 | 99.994097% |
| 403 | `Fbstp` | 4 | 99.992487% | `Prefetchw` | 6 | 99.994228% |
| 404 | `Ficomp` | 4 | 99.992624% | `Psrld` | 6 | 99.994358% |
| 405 | `Fld` | 4 | 99.992761% | `Shrx` | 6 | 99.994488% |
| 406 | `Fnstsw` | 4 | 99.992898% | `Sqrtss` | 6 | 99.994618% |
| 407 | `Frstor` | 4 | 99.993036% | `Vcmpsd` | 6 | 99.994748% |
| 408 | `Phaddd` | 4 | 99.993173% | `Packssdw` | 5 | 99.994857% |
| 409 | `Pmovsxdq` | 4 | 99.993310% | `Pxor` | 5 | 99.994965% |
| 410 | `Pmulld` | 4 | 99.993447% | `Shlx` | 5 | 99.995074% |
| 411 | `Popcnt` | 4 | 99.993585% | `Vpsrlq` | 5 | 99.995182% |
| 412 | `Rsqrtps` | 4 | 99.993722% | `Xgetbv` | 5 | 99.995291% |
| 413 | `Shlx` | 4 | 99.993859% | `Fbstp` | 4 | 99.995378% |
| 414 | `Shrx` | 4 | 99.993996% | `Fld` | 4 | 99.995465% |
| 415 | `Vcvtdq2ps` | 4 | 99.994134% | `Fnstsw` | 4 | 99.995551% |
| 416 | `Vcvttpd2dq` | 4 | 99.994271% | `Frstor` | 4 | 99.995638% |
| 417 | `Vfmsub231sd` | 4 | 99.994408% | `Pmovsxdq` | 4 | 99.995725% |
| 418 | `Vfnmadd231ss` | 4 | 99.994545% | `Pmulld` | 4 | 99.995812% |
| 419 | `Vmaxsd` | 4 | 99.994682% | `Rsqrtps` | 4 | 99.995899% |
| 420 | `Vmaxss` | 4 | 99.994820% | `Vcvtdq2ps` | 4 | 99.995985% |
| 421 | `Vminsd` | 4 | 99.994957% | `Vcvttpd2dq` | 4 | 99.996072% |
| 422 | `Vminss` | 4 | 99.995094% | `Vfmsub231sd` | 4 | 99.996159% |
| 423 | `Vpmullq` | 4 | 99.995231% | `Vfnmadd231ss` | 4 | 99.996246% |
| 424 | `Vpsraq` | 4 | 99.995369% | `Vmaxsd` | 4 | 99.996333% |
| 425 | `Vsqrtss` | 4 | 99.995506% | `Vmaxss` | 4 | 99.996419% |
| 426 | `Fisubr` | 3 | 99.995609% | `Vminsd` | 4 | 99.996506% |
| 427 | `Movhps` | 3 | 99.995712% | `Vminss` | 4 | 99.996593% |
| 428 | `Prefetchw` | 3 | 99.995815% | `Vpackssdw` | 4 | 99.996680% |
| 429 | `Roundss` | 3 | 99.995917% | `Vpmullq` | 4 | 99.996767% |
| 430 | `Vandps` | 3 | 99.996020% | `Vpsraq` | 4 | 99.996853% |
| 431 | `Vcvtss2si` | 3 | 99.996123% | `Vsqrtss` | 4 | 99.996940% |
| 432 | `Verw` | 3 | 99.996226% | `Fadd` | 3 | 99.997005% |
| 433 | `Vfnmadd132sd` | 3 | 99.996329% | `Fisubr` | 3 | 99.997070% |
| 434 | `Vorps` | 3 | 99.996432% | `Movhps` | 3 | 99.997135% |
| 435 | `Vpmovsxdq` | 3 | 99.996535% | `Orpd` | 3 | 99.997201% |
| 436 | `Vpsllq` | 3 | 99.996638% | `Pavgb` | 3 | 99.997266% |
| 437 | `Vroundss` | 3 | 99.996741% | `Vandps` | 3 | 99.997331% |
| 438 | `Cvtpd2dq` | 2 | 99.996809% | `Vcvtss2si` | 3 | 99.997396% |
| 439 | `Fadd` | 2 | 99.996878% | `Verw` | 3 | 99.997461% |
| 440 | `Fcomi` | 2 | 99.996947% | `Vextracti128` | 3 | 99.997526% |
| 441 | `Femms` | 2 | 99.997015% | `Vfnmadd132sd` | 3 | 99.997591% |
| 442 | `Fidivr` | 2 | 99.997084% | `Vorps` | 3 | 99.997656% |
| 443 | `Fisub` | 2 | 99.997153% | `Vpextrq` | 3 | 99.997721% |
| 444 | `Fldcw` | 2 | 99.997221% | `Vpmaskmovq` | 3 | 99.997787% |
| 445 | `Fmulp` | 2 | 99.997290% | `Vpmovsxdq` | 3 | 99.997852% |
| 446 | `Fnclex` | 2 | 99.997358% | `Vpsllq` | 3 | 99.997917% |
| 447 | `Fucomp` | 2 | 99.997427% | `Vroundss` | 3 | 99.997982% |
| 448 | `Lldt` | 2 | 99.997496% | `Cvtpd2dq` | 2 | 99.998025% |
| 449 | `Movlhps` | 2 | 99.997564% | `Fcomi` | 2 | 99.998069% |
| 450 | `Movlps` | 2 | 99.997633% | `Femms` | 2 | 99.998112% |
| 451 | `Orpd` | 2 | 99.997701% | `Fidivr` | 2 | 99.998155% |
| 452 | `Pextrq` | 2 | 99.997770% | `Fisub` | 2 | 99.998199% |
| 453 | `Pinsrq` | 2 | 99.997839% | `Fldcw` | 2 | 99.998242% |
| 454 | `Pmovsxwq` | 2 | 99.997907% | `Fmulp` | 2 | 99.998286% |
| 455 | `Psllq` | 2 | 99.997976% | `Fnclex` | 2 | 99.998329% |
| 456 | `Sets` | 2 | 99.998045% | `Fst` | 2 | 99.998372% |
| 457 | `Sfence` | 2 | 99.998113% | `Fucomp` | 2 | 99.998416% |
| 458 | `Sldt` | 2 | 99.998182% | `Lldt` | 2 | 99.998459% |
| 459 | `Vandnpd` | 2 | 99.998250% | `Movlhps` | 2 | 99.998503% |
| 460 | `Vcvtpd2dq` | 2 | 99.998319% | `Movlps` | 2 | 99.998546% |
| 461 | `Vfmadd132sd` | 2 | 99.998388% | `Pcmpistri` | 2 | 99.998589% |
| 462 | `Vfmsub231ss` | 2 | 99.998456% | `Pinsrq` | 2 | 99.998633% |
| 463 | `Vpackssdw` | 2 | 99.998525% | `Pmovsxwq` | 2 | 99.998676% |
| 464 | `Vsqrtsd` | 2 | 99.998593% | `Psadbw` | 2 | 99.998720% |
| 465 | `Vunpcklps` | 2 | 99.998662% | `Psllq` | 2 | 99.998763% |
| 466 | `Andn` | 1 | 99.998696% | `Sets` | 2 | 99.998806% |
| 467 | `Cmovno` | 1 | 99.998731% | `Sfence` | 2 | 99.998850% |
| 468 | `Cmovo` | 1 | 99.998765% | `Sldt` | 2 | 99.998893% |
| 469 | `Cmpsq` | 1 | 99.998799% | `Vandnpd` | 2 | 99.998937% |
| 470 | `Cvttps2dq` | 1 | 99.998834% | `Vcvtpd2dq` | 2 | 99.998980% |
| 471 | `Fcmovnu` | 1 | 99.998868% | `Vfmadd132sd` | 2 | 99.999023% |
| 472 | `Fcomp` | 1 | 99.998902% | `Vfmsub231ss` | 2 | 99.999067% |
| 473 | `Fdivr` | 1 | 99.998936% | `Vphaddw` | 2 | 99.999110% |
| 474 | `Ffreep` | 1 | 99.998971% | `Vpsadbw` | 2 | 99.999154% |
| 475 | `Fidiv` | 1 | 99.999005% | `Vsqrtsd` | 2 | 99.999197% |
| 476 | `Fldenv` | 1 | 99.999039% | `Vunpcklps` | 2 | 99.999240% |
| 477 | `Fnstcw` | 1 | 99.999074% | `Andn` | 1 | 99.999262% |
| 478 | `Fprem` | 1 | 99.999108% | `Cmovno` | 1 | 99.999284% |
| 479 | `Fst` | 1 | 99.999142% | `Cmovo` | 1 | 99.999306% |
| 480 | `Fucom` | 1 | 99.999177% | `Cmpsq` | 1 | 99.999327% |
| 481 | `Fxch` | 1 | 99.999211% | `Cvttps2dq` | 1 | 99.999349% |
| 482 | `Movntps` | 1 | 99.999245% | `Fbld` | 1 | 99.999371% |
| 483 | `Movsw` | 1 | 99.999280% | `Fcmovbe` | 1 | 99.999392% |
| 484 | `Paddusb` | 1 | 99.999314% | `Fcmovnu` | 1 | 99.999414% |
| 485 | `Pextrd` | 1 | 99.999348% | `Fcomp` | 1 | 99.999436% |
| 486 | `Psadbw` | 1 | 99.999382% | `Fdivr` | 1 | 99.999457% |
| 487 | `Psllw` | 1 | 99.999417% | `Ffreep` | 1 | 99.999479% |
| 488 | `Punpckhdq` | 1 | 99.999451% | `Fidiv` | 1 | 99.999501% |
| 489 | `Punpckhqdq` | 1 | 99.999485% | `Fldenv` | 1 | 99.999523% |
| 490 | `Rcpps` | 1 | 99.999520% | `Fnstcw` | 1 | 99.999544% |
| 491 | `Rdsspq` | 1 | 99.999554% | `Fprem` | 1 | 99.999566% |
| 492 | `Reservednop` | 1 | 99.999588% | `Fucom` | 1 | 99.999588% |
| 493 | `Setns` | 1 | 99.999623% | `Fxch` | 1 | 99.999609% |
| 494 | `Vcvtpd2ps` | 1 | 99.999657% | `Movntps` | 1 | 99.999631% |
| 495 | `Vcvtps2pd` | 1 | 99.999691% | `Movsw` | 1 | 99.999653% |
| 496 | `Verr` | 1 | 99.999726% | `Paddusb` | 1 | 99.999674% |
| 497 | `Vextracti128` | 1 | 99.999760% | `Pextrd` | 1 | 99.999696% |
| 498 | `Vorpd` | 1 | 99.999794% | `Psllw` | 1 | 99.999718% |
| 499 | `Vpextrq` | 1 | 99.999828% | `Punpckhdq` | 1 | 99.999740% |
| 500 | `Vphaddw` | 1 | 99.999863% | `Punpckhqdq` | 1 | 99.999761% |
| 501 | `Vpsadbw` | 1 | 99.999897% | `Rcpps` | 1 | 99.999783% |
| 502 | `Vpsrad` | 1 | 99.999931% | `Rdsspq` | 1 | 99.999805% |
| 503 | `Vpunpckldq` | 1 | 99.999966% | `Reservednop` | 1 | 99.999826% |
| 504 | `Vroundsd` | 1 | 100.000000% | `Setns` | 1 | 99.999848% |
| 505 | | | | `Vcvtpd2ps` | 1 | 99.999870% |
| 506 | | | | `Vcvtps2pd` | 1 | 99.999891% |
| 507 | | | | `Verr` | 1 | 99.999913% |
| 508 | | | | `Vorpd` | 1 | 99.999935% |
| 509 | | | | `Vpsrad` | 1 | 99.999957% |
| 510 | | | | `Vpunpckldq` | 1 | 99.999978% |
| 511 | | | | `Vroundsd` | 1 | 100.000000% |

### Top 80 instruction forms

| Rank | .pdata form | Count | .text form | Count |
|---:|---|---:|---|---:|
| 1 | `Mov_r64_rm64` | 494751 | `Int3` | 1204808 |
| 2 | `Lea_r64_m` | 210461 | `Mov_r64_rm64` | 599725 |
| 3 | `Mov_rm64_r64` | 195300 | `Lea_r64_m` | 244208 |
| 4 | `Call_rel32_64` | 174479 | `Mov_rm64_r64` | 232446 |
| 5 | `Mov_r32_rm32` | 99487 | `Call_rel32_64` | 174480 |
| 6 | `Pop_r64` | 97586 | `Retnq` | 131435 |
| 7 | `Push_r64` | 82771 | `Mov_r32_rm32` | 110843 |
| 8 | `Movzx_r32_rm8` | 74753 | `Pop_r64` | 97631 |
| 9 | `Mov_r32_imm32` | 73188 | `Movzx_r32_rm8` | 88419 |
| 10 | `Add_rm64_imm8` | 72006 | `Push_r64` | 82781 |
| 11 | `Je_rel8_64` | 66480 | `Mov_r32_imm32` | 79962 |
| 12 | `Retnq` | 52764 | `Add_rm64_imm8` | 77540 |
| 13 | `Mov_rm32_r32` | 47880 | `Je_rel8_64` | 75441 |
| 14 | `Mov_rm64_imm32` | 47787 | `Mov_rm64_imm32` | 64315 |
| 15 | `Jmp_rel8_64` | 46728 | `Mov_rm32_r32` | 54531 |
| 16 | `Jne_rel8_64` | 46601 | `Jne_rel8_64` | 54177 |
| 17 | `Cmp_r64_rm64` | 45981 | `Cmp_r64_rm64` | 53890 |
| 18 | `Sub_rm64_imm8` | 45447 | `Jmp_rel32_64` | 49401 |
| 19 | `Xor_r32_rm32` | 42054 | `Jmp_rel8_64` | 48560 |
| 20 | `Mov_rm8_r8` | 38798 | `Mov_rm8_r8` | 46497 |
| 21 | `Test_rm64_r64` | 30796 | `Sub_rm64_imm8` | 45875 |
| 22 | `Cmp_rm64_imm8` | 30373 | `Xor_r32_rm32` | 45784 |
| 23 | `Cmp_rm8_imm8` | 28463 | `Test_rm64_r64` | 33936 |
| 24 | `Sub_r64_rm64` | 28208 | `Cmp_rm64_imm8` | 33078 |
| 25 | `Mov_rm8_imm8` | 26383 | `Sub_r64_rm64` | 32612 |
| 26 | `Nopd` | 24318 | `Cmp_rm8_imm8` | 32592 |
| 27 | `Mov_rm32_imm32` | 23260 | `Mov_rm8_imm8` | 31061 |
| 28 | `Movzx_r32_rm16` | 22958 | `Movzx_r32_rm16` | 27719 |
| 29 | `Jmp_rel32_64` | 21266 | `Mov_rm32_imm32` | 25547 |
| 30 | `Add_r64_rm64` | 20063 | `Nopd` | 24521 |
| 31 | `Jb_rel8_64` | 17287 | `Add_r64_rm64` | 22243 |
| 32 | `Je_rel32_64` | 17224 | `Movups_xmmm128_xmm` | 21179 |
| 33 | `Movups_xmmm128_xmm` | 16773 | `Mov_rm16_r16` | 20699 |
| 34 | `Mov_rm16_r16` | 16014 | `Jb_rel8_64` | 19313 |
| 35 | `Jbe_rel8_64` | 14860 | `Je_rel32_64` | 17568 |
| 36 | `Mov_r8_imm8` | 14203 | `Movups_xmm_xmmm128` | 16402 |
| 37 | `Test_rm8_r8` | 13851 | `Mov_r8_imm8` | 16299 |
| 38 | `Xor_r64_rm64` | 13717 | `Jbe_rel8_64` | 15614 |
| 39 | `Call_rm64` | 13543 | `Test_rm8_r8` | 14660 |
| 40 | `Movups_xmm_xmmm128` | 13442 | `Xor_r64_rm64` | 13790 |
| 41 | `Cmp_rm32_imm8` | 11836 | `Call_rm64` | 13543 |
| 42 | `Test_rm32_r32` | 11381 | `Cmp_rm32_imm8` | 12686 |
| 43 | `Cmp_r32_rm32` | 10850 | `Test_rm32_r32` | 12123 |
| 44 | `Jae_rel8_64` | 10265 | `Cmp_r32_rm32` | 11728 |
| 45 | `Int3` | 9501 | `Jae_rel8_64` | 11430 |
| 46 | `Lea_r32_m` | 9482 | `Ja_rel8_64` | 10843 |
| 47 | `Ja_rel8_64` | 9096 | `Mov_r64_imm64` | 10561 |
| 48 | `Jne_rel32_64` | 8984 | `Xorps_xmm_xmmm128` | 10189 |
| 49 | `Xorps_xmm_xmmm128` | 8944 | `Xor_r8_rm8` | 10122 |
| 50 | `Add_r32_rm32` | 8478 | `Lea_r32_m` | 10092 |
| 51 | `Mov_r64_imm64` | 8333 | `Jne_rel32_64` | 9462 |
| 52 | `Xor_r8_rm8` | 8201 | `Add_r32_rm32` | 9249 |
| 53 | `Movaps_xmmm128_xmm` | 8027 | `Inc_rm64` | 8685 |
| 54 | `Movsxd_r64_rm32` | 7916 | `Movsxd_r64_rm32` | 8590 |
| 55 | `Inc_rm64` | 7714 | `Sar_rm64_imm8` | 8449 |
| 56 | `Cmp_rm64_imm32` | 7409 | `Cmp_rm64_imm32` | 8445 |
| 57 | `Ja_rel32_64` | 7297 | `Nop_rm32` | 8325 |
| 58 | `Nop_rm32` | 7190 | `Movaps_xmmm128_xmm` | 8027 |
| 59 | `Sub_r32_rm32` | 7111 | `Sub_r32_rm32` | 7863 |
| 60 | `Int_imm8` | 6744 | `Int_imm8` | 7705 |
| 61 | `Sar_rm64_imm8` | 6657 | `Ja_rel32_64` | 7316 |
| 62 | `Movaps_xmm_xmmm128` | 6418 | `And_rm32_imm8` | 6867 |
| 63 | `And_rm32_imm8` | 6284 | `Movaps_xmm_xmmm128` | 6666 |
| 64 | `Add_rm64_imm32` | 5917 | `Test_rm8_imm8` | 6555 |
| 65 | `Or_r32_rm32` | 5786 | `Add_rm64_imm32` | 6508 |
| 66 | `Sub_rm64_imm32` | 5691 | `Or_r32_rm32` | 6344 |
| 67 | `Test_rm8_imm8` | 5657 | `Shr_rm64_imm8` | 6256 |
| 68 | `Shl_rm32_imm8` | 5566 | `Shr_rm32_imm8` | 6150 |
| 69 | `Shr_rm32_imm8` | 5483 | `Shl_rm32_imm8` | 6125 |
| 70 | `Cmp_RAX_imm32` | 5391 | `Sub_rm64_imm32` | 5716 |
| 71 | `Shr_rm64_imm8` | 5229 | `Cmp_RAX_imm32` | 5410 |
| 72 | `Inc_rm32` | 4706 | `Inc_rm32` | 5076 |
| 73 | `Nop_rm16` | 4396 | `Shl_rm64_imm8` | 5049 |
| 74 | `Shl_rm64_imm8` | 4160 | `Nop_rm16` | 5047 |
| 75 | `And_rm64_imm8` | 4029 | `Retnq_imm16` | 4581 |
| 76 | `Mov_rm16_imm16` | 3856 | `Dec_rm32` | 4314 |
| 77 | `Dec_rm32` | 3537 | `And_rm64_imm8` | 4297 |
| 78 | `Jge_rel8_64` | 3323 | `Mov_rm16_imm16` | 4160 |
| 79 | `Jb_rel32_64` | 3192 | `Cmp_rm64_r64` | 3930 |
| 80 | `Jle_rel8_64` | 3186 | `Cmp_rm8_r8` | 3665 |

<details><summary>.pdata invalid ranges (hexadecimal RVAs, end exclusive)</summary>

```text
000862bc..000862c3  000862c5..000862c7  000862cd..000862d3  000862d8..000862df
0008b060..0008b062  0008b06f..0008b0bd  000b199c..000b199e  000b19c3..000b19c4
000b7c24..000b7c26  000b7c4b..000b7c4c  000bbc14..000bbc16  000bbc3d..000bbc40
000bca8d..000bca93  000c0358..000c035a  000c0364..000c0366  000c0368..000c036a
000c0380..000c0382  000c4aac..000c4aae  000c4ac0..000c4ac2  000c4ac4..000c4ac6
000c4ac8..000c4aca  000c4b3f..000c4b41  000c5d48..000c5d4a  000c5da2..000c5da4
000c5daa..000c5dac  000c5db2..000c5db4  000c5dba..000c5dbc  000c5e82..000c5e8c
000c5f0f..000c5f10  000e0903..000e0904  000e0c83..000e0c84  000f1811..000f1813
000f1815..000f1817  000f1819..000f181b  000f1846..000f1848  000f245c..000f245f
000f2471..000f2473  000f2475..000f2477  000f248e..000f2491  000f24eb..000f24ed
000f251c..000f251e  000f2526..000f252a  000f2820..000f2824  000f2829..000f282b
000f285a..000f285c  000f2f5d..000f2f61  000f2fb7..000f2fb8  000f3394..000f3396
000f33af..000f33b4  001211bd..001211be  00122079..0012207b  00122081..00122083
001220a8..001220ab  001220b9..001220bb  001220bd..001220bf  001220cd..001220cf
001220d1..001220d3  001220d5..001220d7  001220e0..001220e4  00133f67..00133f68
00139640..00139642  0013966a..0013966e  00139673..0013967f  001398cc..001398d2
001398f6..001398fa  001398ff..0013990b  00143131..00143133  00143148..0014314a
0017211e..00172120  00172122..00172124  00172126..00172128  0017212a..0017212c
0017213b..0017214d  00183109..0018310b  00183111..00183113  0018311b..0018311c
001a4907..001a490c  001a4f30..001a4f32  001a4f5f..001a4f60  001a72c4..001a72c6
001a72d3..001a72d4  001a768c..001a7690  001d7915..001d79e4  001da0d6..001da0d8
001da13b..001da13c  001dcdb1..001dcdb3  001dfbb4..001dfbb6  001dfbc0..001dfbc1
001e4146..001e4148  001e414a..001e414c  001e4159..001e4164  001e4169..001e416b
001e416d..001e4170  001e417e..001e4180  001e418a..001e418c  001e4192..001e4194
001e41c0..001e41c2  001e41d3..001e41d5  001e41ef..001e41f3  001e420f..001e4213
001e4c10..001e4c18  001e4c1d..001e4c20  001e4c25..001e4c2c  001e4c31..001e4c34
001e4c36..001e4c3c  001e63a9..001e63ab  001e63ad..001e63af  001e63b1..001e63b7
001e63b9..001e63bf  001ec64c..001ec650  001ec651..001ec699  001ec6ed..001ec6ef
001ec6f1..001ec6f2  001ef548..001ef54c  001ef551..001ef554  001ef556..001ef558
001ef55a..001ef560  001ef561..001ef564  001f4b26..001f4b28  001f4b42..001f4b44
001f4b46..001f4b48  001f4b56..001f4b58  001f4b6e..001f4b70  001f4b75..001f4b78
001f4b79..001f4b7c  001f4b7e..001f4b80  001f4b82..001f4b84  001f4b85..001f4b87
001f4b89..001f4b8b  001f4b9a..001f4b9c  001f4ba6..001f4ba8  001f4baa..001f4bac
001f4bc2..001f4bc8  001f4bca..001f4bcc  001f4bce..001f4bd0  001f4bd2..001f4bd4
001f4bed..001f4bf0  001f4bf5..001f4bfc  001f4c02..001f4c04  001f4c05..001f4c0c
001f4c12..001f4c18  001f4c1a..001f4c1c  001fb4b2..001fb4b4  001fb4ba..001fb4bc
001fb4ca..001fb4cc  001fb4d2..001fb4d4  001fb4d6..001fb4d8  001fb4da..001fb4e0
0025bafe..0025bb00  0025ead5..0025ead7  0025eae7..0025eaec  00260689..0026068b
00260691..00260693  00260695..00260697  0026069a..0026069c  00270c32..00270c38
00270c43..00270c44  0027ce24..0027ce27  0027ce29..0027ce2b  0027ce32..0027ce34
0027ce4b..0027ce4c  0031cda4..0031cda5  0031d689..0031d68b  0031d68d..0031d68f
0031d691..0031d693  00326173..00326174  0032f0a4..0032f0a6  0032f102..0032f104
0032f108..0032f160  0032f16b..0032f16d  0032f173..0032f175  0032f177..0032f179
0032f17d..0032f17e  00337a83..00337a84  00337c47..00337c48  00338960..00338962
0033a8ff..0033a904  003508d9..003508db  003508dd..003508df  003508fb..00350900
00359c45..00359c47  00359c49..00359c4b  00359c4d..00359c4f  00359c51..00359c54
0045728f..00457290  00459088..0045908a  004590ae..004590b0  004596fa..004596fc
0047f8ab..0047f8ac  004804a7..004804a8  0048119d..0048119f  004811d8..004811dc
004815c0..004815c2  004815d8..004815da  004815fe..00481600  00484ec5..00484ec8
00493845..00493848  004a2765..004a2767  004a27c9..004a27cb  004a27cd..004a27cf
004a27d5..004a27d7  004a27e9..004a27eb  004a27f1..004a280d  004a2811..004a2813
004a2815..004a281d  004a2826..004a282e  004a2834..004a2838  004a2841..004a2843
004a2869..004a287d  004a287f..004a289d  004a289f..004a28a1  004a28de..004a28ea
004a28ef..004a28f9  004a28fb..004a2901  004a2903..004a2909  004a2d30..004a2d32
004a2d9c..004a2d9e  004aea74..004aea76  004aead3..004aead4  004b39c8..004b39cc
004b39d1..004b39d3  004b39ee..004b39f0  004b41e0..004b41e2  004b4201..004b4203
004b4205..004b4208  004b91d6..004b91dc  004bba56..004bba58  004c2809..004c280b
004c280d..004c280f  004c2815..004c2817  004c2819..004c281b  004c2829..004c282b
004c2839..004c283b  004c2845..004c2847  004c2849..004c284b  004c284d..004c284f
004c2851..004c2853  004c2855..004c2857  004c2859..004c285b  004c285d..004c285f
004c2869..004c286b  004c2875..004c2877  004c2879..004c287b  004c2881..004c2883
004c2885..004c2887  004c2889..004c288c  004c3c60..004c3c62  004c3c81..004c3c83
004c3c95..004c3c98  004c40fd..004c40ff  004c4109..004c410c  004c82cd..004c82cf
004c9720..004c9722  004c975d..004c9779  004c9792..004c9794  004cd6cd..004cd6cf
004cd6d5..004cd6d7  004cd6f8..004cd6f9  004cd79a..004cd79c  004cf435..004cf437
004cf47e..004cf480  004cff2a..004cff2c  004d293a..004d293c  004d35c9..004d35cb
004d35d1..004d35d3  004d35fa..004d35fc  004d507e..004d5080  004d56ce..004d56d4
004d6b4b..004d6b4c  004d76d2..004d76d4  004d9305..004d930a  004d9319..004d9325
004d9326..004d9328  004d9a6e..004d9a70  004dae96..004dae9c  004dbf6f..004dbf74
004e4b5d..004e4b64  004e8b8c..004e8b8e  004e9dee..004e9df0  004f5280..004f5282
004f52d1..004f52d2  004fbcd6..004fbcd8  0050566f..00505670  0050a2b1..0050a2b4
0050af67..0050af68  0058a54b..0058a54c  0059c9e0..0059c9e2  0059c9e5..0059c9e9
0059c9f1..0059c9f7  0059ca09..0059ca0d  0059ca1d..0059ca1f  0059ca21..0059ca23
0059ca25..0059ca2c  005b03a0..005b03a2  005b03cf..005b03d0  005cb563..005cb564
005d23cf..005d23d0  005d2d6b..005d2d6c  005d49bc..005d49be  005d49dd..005d49fd
005d4a5b..005d4a5c  005d5f9b..005d5f9c  005e3f90..005e3f92  005e3faf..005e3fb0
005e3fe5..005e3fe7  005e3fe9..005e3feb  005e3fed..005e3fef  005e3ff1..005e3ff3
005e3ff5..005e3ff7  005e3ff9..005e3ffb  005e3ffd..005e4000  005ec880..005ec882
005ec885..005ec887  005ec891..005ec893  005ec895..005ec897  005ec89d..005ec89f
005ec8b1..005ec8b4  005ecdb7..005ecdb8  005ed18d..005ed18f  005ed1ab..005ed1ac
005edc87..005edc88  005eee87..005eee88  005eef5b..005eef5c  005efc9f..005efca0
005f06ec..005f06ef  005f0715..005f0717  005f071d..005f071f  005f0725..005f0727
005f072b..005f072c  005f504b..005f504c  005f684b..005f6850  005f712f..005f7130
005fa470..005fa476  005fa48f..005fa490  005fa4df..005fa4e0  005fa7ef..005fa7f0
005fa9e3..005fa9e8  005fac5f..005fac60  005fb673..005fb678  0060cac2..0060cac4
0060cac6..0060cac8  0060caca..0060cacc  0060cace..0060cad0  0060cad2..0060cad4
0060cad6..0060cadc  0060cafc..0060caff  0061fd9a..0061fd9c  0061fd9e..0061fda0
0061fda6..0061fda8  0061fdaa..0061fdac  0061fdae..0061fdb0  00642ca2..00642ca4
00642ce6..00642cea  00642dd0..00642dd2  00642e4d..00642e50  0065f402..0065f404
0066dbcd..0066dbcf  0066dbd5..0066dbd7  0066dbdd..0066dbdf  0066dbe5..0066dbe7
0066dbed..0066dbef  0066dbf5..0066dbf7  0066dbf9..0066dbfb  0066dc05..0066dc08
0066e5ee..0066e5f0  0066f505..0066f508  0067d2bd..0067d2c4  00682379..0068237b
006823a1..006823a4  006838b0..006838b3  006838b9..006838bb  006838cd..006838cf
006838d8..006838da  006838e1..006838e4  006c1289..006c128c  006c1e4d..006c1e4f
006c1e59..006c1e5b  006c1e6d..006c1e6f  006c1e79..006c1e7c  006c20c9..006c20cb
006c20cd..006c20cf  006c20d1..006c20d3  006c20d5..006c20d7  006c20d9..006c20db
006c20dd..006c20df  006c20e1..006c20e3  006c20e5..006c20e7  006c20e9..006c20eb
006c20f1..006c20f3  006c20f5..006c20f7  006c20fd..006c2100  006c2939..006c293c
006c6cbb..006c6cbc  006c773d..006c7743  006c7747..006c774d  006f2ccc..006f2cce
006f2d57..006f2d59  006f4c03..006f4c04  006f4ceb..006f4cec  006f7323..006f7324
006f739c..006f739f  006f73c3..006f73c4  006fa673..006fa674  00710749..00710750
0075232c..00752330  00759d25..00759d27  007604b8..007604ba  00760629..0076062c
0076240c..00762414  0076268c..0076268e  007627e5..007627e7  007627f1..007627f3
007627f8..007627fb  00762800..00762803  00762ad4..00762ad6  00762c0c..00762c14
007675e3..007675e4  00769fac..00769fae  00769fc0..00769fc2  00769fc4..00769fc6
0076a03f..0076a041  0076aa00..0076aa03  0076aa08..0076aa0b  0076b2aa..0076b2ac
0076b2b2..0076b2b4  0076b2ba..0076b2bc  0076b382..0076b38c  0076b3ac..0076b3ae
0076b40f..0076b410  0076e0dc..0076e0de  0076e0e4..0076e0e6  0076e4b0..0076e4b2
0076ee78..0076ee7a  0076ee7c..0076ee7e  0076ee80..0076ee82  0076ee84..0076ee86
0076eea0..0076eea2  0076eea8..0076eeaa  0076eec5..0076eec7  0076eef0..0076eef4
0076f42c..0076f430  0076f431..0076f434  0076f435..0076f438  0076f48d..0076f490
0077079d..0077079f  007707a5..007707a7  007707ac..007707ae  007707b0..007707b6
007707c0..007707c6  007707c8..007707ce  007707d8..007707de  007707e0..007707e6
007707e8..007707ea  007707f1..007707f3  007707f9..007707fb  00770801..00770803
00770805..00770807  0077080d..0077080f  00770819..0077081b  00770825..00770827
0077082d..0077082f  00770835..00770837  0077083d..0077083f  00770845..00770848
007716c1..007716c3  007716c5..007716c7  007716d1..007716d3  007716d9..007716db
007716dd..007716df  007716e1..007716e4  00771cad..00771caf  00771cb5..00771cb7
0077d2a8..0077d2aa  0077d2d0..0077d2d1  0078822c..0078822d  0079791f..00797920
00797bd0..00797bd2  007b5238..007b523a  007b5254..007b5258  007b6511..007b6517
007b6519..007b651f  007b6531..007b6533  007b6535..007b6537  007b6539..007b6544
007b6e20..007b6e22  007b6e35..007b6e38  007b8bec..007b8bf0  007bc1ac..007bc1b0
007bc1cd..007bc1d0  007c4b1c..007c4b1e  007c530a..007c530b  007d40c0..007d40c2
007d4171..007d4172  007f1b28..007f1b2a  007f1b31..007f1b33  00805a7e..00805a80
00806fb0..00806fb2  00806fdd..00806fe1  00806fe3..00806fe4  00808a46..00808a48
0080a302..0080a306  0080c21a..0080c21c  0080d17d..0080d17f  0080d1b5..0080d1b7
0080d1c5..0080d1c7  0080d1d1..0080d1d4  0080d689..0080d68b  0080d695..0080d697
0080d69d..0080d69f  0080d6a5..0080d6c3  0080d6c7..0080d6d9  0080d6db..0080d718
0081373c..00813740  00820ab4..00820abc  00820abd..00820abf  00820ac5..00820ac7
00820ac9..00820acb  00820ad5..00820ad7  00820ada..00820adc  00820ade..00820ae0
00820ae2..00820ae4  00820ae6..00820ae8  00820aea..00820aec  00820aee..00820af0
00820af2..00820af4  00820af6..00820af8  00820afa..00820afc  00820afe..00820b00
00820b2a..00820b2c  00820b3e..00820b40  008233c6..008233c8  008233ca..008233cc
008233df..008233e0  0083395d..00833960  00833c20..00833c22  00833c6f..00833c70
008353ce..008353d0  00837433..00837434  008374cc..008374ce  008374e2..008374e4
00837592..00837594  00837643..00837644  008376f2..008376f4  008377a2..008377a4
00837853..00837854  00837902..00837904  008379b2..008379b4  00837a63..00837a64
00837b0f..00837b14  00837bc2..00837bc4  00837c5c..00837c5f  00837c73..00837c74
00837d23..00837d24  00837dd2..00837dd4  00837e83..00837e84  00837f33..00837f34
00837fcc..00837fce  00837fe2..00837fe4  00838091..00838094  00838141..00838144
008381f2..008381f4  00843405..00843408  00852638..0085263a  00852679..0085267a
0086b72c..0086b72e  0086b754..0086b758  0086bc3d..0086bc40  008785a0..008785a2
008785a4..008785a6  008785ac..008785ae  008785b8..008785ba  00878628..0087862a
00878655..00878658  00879438..0087943a  00879444..00879446  00879467..00879468
0087c708..0087c730  0087f370..0087f374  0087f394..0087f396  0087f398..0087f39a
00885f28..00885f2a  00885fed..00885ff0  008866b8..008866ba  008866d4..008866d6
008866d8..008866da  008866dc..008866de  008866e0..008866e2  008867b4..008867ba
00888351..0088836b  00888378..0088838c  00888392..0088842c  00888530..00888532
00888550..00888552  00888568..00888578  0088857f..00888581  00888587..0088858a
00888597..0088859a  008885a3..008885c1  008885f0..008885f2  008885fd..008885ff
00888605..00888607  00888621..00888623  00888629..0088862a  008990a4..008990a6
008990a8..008990aa  008990ac..008990b3  008990b5..008990ba  008990c2..008990ce
008990d0..008990db  0089e54c..0089e54e  0089e554..0089e556  0089e584..0089e58a
0089e5ba..0089e5bc  0089e5ce..0089e5cf  008a18d5..008a18d7  008a18dd..008a18df
008a18f9..008a18fb  008a1904..008a1906  008a190d..008a190f  008a1915..008a1917
008a1964..008a1966  008a19b4..008a19b6  008a19b8..008a19bb  008a19c5..008a19c7
008a19cd..008a19cf  008a19d1..008a19d3  008a19d5..008a19d7  008a19d9..008a19db
008a19e1..008a19e3  008a19ed..008a19ef  008a19fd..008a19ff  008a1a01..008a1a03
008a1a05..008a1a07  008a1a30..008a1a32  008a1a3d..008a1a3f  008a1a41..008a1a43
008a1a63..008a1a65  008a1a7b..008a1a7e  008a1a86..008a1a88  008a1aab..008a1aac
008a3838..008a383a  008a3848..008a384c  008a79b5..008a79cb  008a79d1..008a79e5
008a7a32..008a7a4a  008a7a51..008a7a61  008abf38..008abf3c  008b1158..008b115a
008b398c..008b398e  008b39af..008b39b0  008b61e5..008b61e7  008b61fd..008b61ff
008b6205..008b6207  008b6209..008b620b  008b620d..008b620f  008b6211..008b6213
008b6215..008b6217  008b621d..008b621f  008b6221..008b6223  008b622d..008b622f
008b6235..008b6237  008b6239..008b623b  008b623d..008b6240  008b6461..008b6467
008b6469..008b646f  008b6474..008b6476  008b66dc..008b66de  008b670c..008b670e
008b861c..008b861e  008b8620..008b8622  008b863f..008b868f  008b8691..008b86b0
008b8fa4..008b8fa6  008b8fc5..008b9017  008b9019..008b9035  008b905b..008b90ab
008b90ad..008b90cc  008bdb4e..008bdb8e  008bdb90..008bdbf6  008bdbf9..008bdbfd
008bdc05..008bdc07  008bdc09..008bdc0b  008bdc19..008bdc1b  008bdc1d..008bdc1f
008bdc25..008bdc27  008bdc31..008bdc33  008bdc40..008bdc44  008bdde3..008bdde4
008beeec..008beeee  008beefc..008bef2e  008bef33..008befaf  008befc0..008befc3
008befd8..008befde  008befe0..008befe2  008bf00e..008bf010  008c26f7..008c26fc
008cae24..008cae26  008cae38..008cae3a  008cae9b..008cae9d  008caea6..008caeac
008cc420..008cc422  008cc464..008cc466  008cc4e7..008cc4ed  008cc4fc..008cc4fe
008cc506..008cc508  008cc564..008cc566  008cc568..008cc56a  008cc5b1..008cc5b4
008cddb4..008cddb6  008cddc4..008cddc6  008cddcc..008cddcf  008cddd1..008cddd3
008cdde1..008cdde3  008cddf9..008cddfb  008cddfd..008cddff  008cde01..008cde03
008cde05..008cde07  008cde09..008cde0b  008cde14..008cde16  008cdec0..008cdec2
008cdecc..008cdedb  008cdeea..008cdeec  008cdef1..008cdf00  008cdf0a..008cdf0c
008cdf27..008cdf29  008cdf2f..008cdf32  008cdf3b..008cdf40  008cdf47..008cdf4a
008cdf53..008cdf5e  008d1290..008d1292  008d137b..008d137c  008d14e7..008d14ec
008d169d..008d169f  008d16a8..008d16aa  008d16b0..008d16b3  008d16b9..008d16bc
008d20d8..008d20da  008d20e9..008d20ec  008d21b7..008d21b8  008d221b..008d221c
008d33a3..008d33a4  008d3f10..008d3f12  008d3f34..008d3f36  008d414b..008d414c
008e90e5..008e90e7  008e90eb..008e90ed  008e90ef..008e90f1  008e90f8..008e9104
008e9109..008e910d  008e9118..008e9119  008efcbc..008efcbe  008efcc0..008efcc2
008efcd8..008efcda  008efcdc..008efcde  008f0891..008f0894  008f2ce4..008f2ce6
008f2ceb..008f2cec  008f6ea0..008f6ea2  008f8ae1..008f8ae4  008f8ebd..008f8ec0
008f8fc4..008f8fc6  008f8fcd..008f8fe8  008fd9c8..008fd9cb  008fd9d8..008fd9dc
008fd9e8..008fd9ec  0090ee31..0090ee33  0090ee6f..0090ee70  00915ee3..00915ee4
009227dd..009227df  009227e1..009227e3  009227e9..009227eb  009227f9..009227fc
00923039..0092303b  0092ba63..0092ba64  0092bb6b..0092bb6c  0092d603..0092d604
0092d861..0092d863  0092d869..0092d86b  0092d871..0092d873  0092d88f..0092d890
0092d9db..0092d9dc  0092f063..0092f064  0092f2a5..0092f2a7  0092f2a9..0092f2ab
0092f2ad..0092f2af  0092f2d7..0092f2d8  00930829..0093082b  0093083d..0093083f
00930841..00930843  00930855..00930857  00930859..0093085c  00932a14..00932a18
00932a39..00932a3c  00945227..00945228  00945deb..00945dec  00946094..00946097
009460c7..009460c8  00947a5b..00947a5c  00947d1f..00947d20  00949301..00949305
00949311..00949323  009496cf..009496d0  0094abc7..0094abc8  00958705..00958707
0095870d..0095870f  00958711..00958713  00958715..00958717  00958719..00958720
0096319b..0096319c  0096350f..00963514  00963dc5..00963dc8  00964101..00964103
00964109..0096410b  0096410d..0096410f  0096411b..00964120  009642df..009642e0
0096432f..00964330  009644eb..009644f0  009646af..009646b0  0096473f..00964740
00964907..0096490c  00964e63..00964e64  00965cbb..00965cc0  00965e73..00965e74
00965fef..00965ff4  00966139..0096613b  0096614d..0096614f  00966151..00966154
009662a5..009662ab  009662b1..009662b3  009662b5..009662b7  009662bd..009662c4
0096641f..00966424  0096658f..00966594  009666ef..009666f4  00966973..00966974
00966ad3..00966ad4  00968279..0096827b  00968297..00968298  009697ef..009697f0
0096b7e7..0096b7ec  0096bc1f..0096bc20  0096be48..0096be4a  0096be65..0096be68
0096c1d4..0096c1d6  0096c209..0096c20c  0096d775..0096d777  0096d77d..0096d77f
0096d785..0096d78c  0096e49b..0096e4a0  0096ebd0..0096ebd2  0096ebef..0096ebf0
009701a3..009701a8  00970577..0097057c  00971c6d..00971c6f  00971c71..00971c73
00971c75..00971c77  00971c79..00971c7b  00971c7d..00971c7f  00971c81..00971c83
00971c85..00971c88  0097298b..0097298c  00972d84..00972d86  00972dc3..00972dc4
00972fb0..00972fb2  00972fcf..00972fd0  00973483..00973484  009735ff..00973604
00977fd5..00977fd7  00977fe3..00977fe5  00979114..00979116  0097977b..00979780
00979c48..00979c4c  00979c8d..00979c8f  00979cde..00979cdf  0097a77f..0097a784
0097b991..0097b993  0097b998..0097b99d  0097be88..0097be8a  0097f05c..0097f05e
0097f087..0097f088  0097f30d..0097f30f  0097f325..0097f327  0097f329..0097f345
0097f349..0097f353  0097f355..0097f35f  0097f364..0097f369  009f9ff5..009f9ff7
009fa001..009fa003  009fa005..009fa007  009fa009..009fa00b  009fa00d..009fa00f
009fa011..009fa013  009fa015..009fa017  009fa019..009fa01c  009fb82f..009fb830
00a06106..00a06108  00a0c949..00a0c94b  00a0c951..00a0c953  00a0c962..00a0c964
00a0cfac..00a0cfae  00a0cff7..00a0cff8  00a2744b..00a2744c  00a2c4e9..00a2c4ee
00a2c4f7..00a2c4f8  00a2c769..00a2c773  00a2c775..00a2c777  00a2c779..00a2c77b
00a2c77d..00a2c77f  00a2c781..00a2c783  00a2c785..00a2c787  00a2c789..00a2c78c
00a2d401..00a2d404  00a4955a..00a4955b  00a5a409..00a5a40c  00a5ab7c..00a5ab7e
00a5abb7..00a5abbc  00a5cd37..00a5cd38  00a656c7..00a656c8  00a658e7..00a658ec
00a6afc7..00a6afc8  00a6bdb1..00a6bdb4  00a6c7e0..00a6c7e3  00a6c7e9..00a6c7eb
00a6c7ed..00a6c7ef  00a6c7f1..00a6c7f3  00a6c7f7..00a6c7f8  00a6f159..00a6f15b
00a6f161..00a6f163  00a6f165..00a6f167  00a6f169..00a6f16b  00a6f16f..00a6f170
00a79409..00a7940b  00a7946b..00a7946c  00a7e1ac..00a7e1ae  00a7e1b5..00a7e1b7
00a7e1c5..00a7e1c7  00a7e1c9..00a7e1cb  00a7e1e1..00a7e1e3  00a7e209..00a7e213
00a7e215..00a7e217  00a7e29d..00a7e29f  00a7e2a5..00a7e2a7  00a7e2ad..00a7e2af
00a7e2b5..00a7e2b7  00a7e2bd..00a7e2c6  00a7e304..00a7e305  00a7f4ad..00a7f4b7
00a7f4b9..00a7f4e9  00a8d6f5..00a8d6f7  00a8d6f9..00a8d6fb  00a8d6fd..00a8d6ff
00a8d701..00a8d703  00a8d705..00a8d707  00a8d709..00a8d70b  00a8d70d..00a8d710
00a8dc28..00a8dc2a  00a8dc45..00a8dc48  00a91ce2..00a91ce4  00a98c7d..00a98c80
00a99135..00a9913e  00a99145..00a9914a  00a9915f..00a99164  00a992a6..00a992a8
00a99573..00a99574  00a998b3..00a998b4  00a99992..00a99994  00a9b032..00a9b034
00ab2550..00ab2552  00ab2569..00ab256b  00ab258d..00ab2590  00ab43d3..00ab43d4
00ab5543..00ab5544  00ab5713..00ab5714  00ab5d37..00ab5d38  00ab67d3..00ab67d4
00ab752b..00ab752c  00abbb1f..00abbb20  00abbc77..00abbc78  00ac76a7..00ac76a8
00add353..00add358  00addde8..00adddea  00adde05..00adde07  00adde09..00adde0c
00aef64b..00aef64c  00af5b7b..00af5b7c  00b28441..00b28443  00b28460..00b28462
00b28e64..00b28e66  00b28e68..00b28e6f  00b28e74..00b28e7b  00b28e83..00b28e84
00b2930d..00b29317  00b2dd97..00b2dd98  00b3af74..00b3af76  00b3af78..00b3af7a
00b3d809..00b3d80b  00b3d80d..00b3d80f  00b3d811..00b3d813  00b3d815..00b3d817
00b3d819..00b3d81b  00b3d824..00b3d828  00b3d829..00b3d82c  00b3f7df..00b3f7e4
00b40841..00b40843  00b43efc..00b43efe  00b4431c..00b4431e  00b4bcbc..00b4bcbe
00b4bd7c..00b4bd7d  00b4d301..00b4d303  00b4d314..00b4d317  00b4f468..00b4f46b
00b4f498..00b4f49a  00b4f4a1..00b4f4a4  00b4f55c..00b4f55d  00b531e0..00b531e2
00b531f6..00b531f7  00b55398..00b5539a  00b55424..00b55425  00b59e72..00b59e73
00b5f97c..00b5f97e  00b5f98c..00b5f98e  00b5f9f2..00b5f9f3  00b66f50..00b66f52
00b66f5c..00b66f66  00b66f6b..00b66f87  00b66fa9..00b66fad  00b66fb0..00b66fb4
00b66fb9..00b66fc6  00b7e8c0..00b7e8c2  00b7e8c4..00b7e8c6  00b86acf..00b86ad3
00b86ae1..00b86ae2  00b8d159..00b8d15f  00b8d179..00b8d17b  00b92c34..00b92c36
00b938c1..00b938c4  00b943af..00b943b0  00b94cfa..00b94cfc  00b97907..00b9790c
00b98a25..00b98a28  00b9c09c..00b9c09e  00b9c0f6..00b9c0f8  00b9fa7a..00b9fa7c
00bc267e..00bc268e  00bc2690..00bc2694  00c136bd..00c136c0  00c79d20..00c79d22
00c79d28..00c79d2c  00c79d54..00c79d56  00c79d5e..00c79d78  00c79d7d..00c79d7f
00c79d84..00c79d8a  00c79d92..00c79d98  00c79da6..00c79dae  00c79db0..00c79db1
00c7a2fc..00c7a2fe  00c7a33e..00c7a358  00c7a35d..00c7a35f  00c7a364..00c7a36a
00c7a372..00c7a378  00c7a386..00c7a38e  00c7a390..00c7a391  00c87f3e..00c87f58
00c87f5d..00c87f5f  00c87f64..00c87f6a  00c87f72..00c87f78  00c87f86..00c87f8e
00c87f90..00c87f91  00c9bdc0..00c9bdc6  00c9bdd2..00c9bdd4  00c9bea5..00c9bea7
00c9bea9..00c9beaa  00c9c39f..00c9c3a0  00c9e0b9..00c9e10d  00c9e111..00c9e112
00c9e4d4..00c9e4d6  00c9e4f3..00c9e4f4  00ca1ce1..00ca1ce3  00ca1ce5..00ca1ce7
00ca1ce9..00ca1ceb  00ca1cf5..00ca1d25  00ca1d2f..00ca1d35  00ca1d50..00ca1d54
00ca1d81..00ca1d83  00ca1de9..00ca1deb  00ca1ded..00ca1def  00ca1df1..00ca1df3
00ca1df5..00ca1df7  00ca1dfd..00ca1dff  00ca1e01..00ca1e03  00ca1e05..00ca1e07
00ca1e09..00ca1e0b  00ca1e0d..00ca1e0f  00ca1e15..00ca1e17  00ca1e19..00ca1e20
00ca2e28..00ca2e2a  00ca2eab..00ca2ead  00ca2ecd..00ca2ecf  00ca2ed5..00ca2ed7
00ca2eea..00ca2eec  00ca4379..00ca437b  00ca437d..00ca437f  00ca43bb..00ca43be
00ca6720..00ca6722  00ca6769..00ca676f  00ca67c1..00ca67c3  00ca706a..00ca706c
00d04128..00d0412a  00d04161..00d04163  00d04165..00d04167  00d04169..00d0416b
00d04171..00d04173  00d04179..00d0417b  00d04185..00d04187  00d0418d..00d0418f
00d04195..00d04197  00d04199..00d0419b  00d0419d..00d0419f  00d13e50..00d13e54
00d13fc9..00d13fcb  00d27488..00d2748e
```

</details>

<details><summary>.text invalid ranges (hexadecimal RVAs, end exclusive)</summary>

```text
000862bc..000862c3  000862c5..000862c7  000862cd..000862d3  000862d8..000862df
0008b060..0008b062  0008b06f..0008b0bd  0008c7d1..0008c7d3  0008c7d9..0008c7db
0008c7dd..0008c7df  0008c7e1..0008c7e3  0008c7e5..0008c7e7  0008c7e9..0008c7eb
0008c7ed..0008c7ef  0008c7f1..0008c7f3  0008c7f5..0008c7f7  000b199c..000b199e
000b7c24..000b7c26  000bbc14..000bbc16  000bca8d..000bca93  000c0358..000c035a
000c0364..000c0366  000c0368..000c036a  000c0380..000c0382  000c4aac..000c4aae
000c4ac0..000c4ac2  000c4ac4..000c4ac6  000c4ac8..000c4aca  000c4b3f..000c4b41
000c5d48..000c5d4a  000c5da2..000c5da4  000c5daa..000c5dac  000c5db2..000c5db4
000c5dba..000c5dbc  000c5e82..000c5e8c  000f1811..000f1813  000f1815..000f1817
000f1819..000f181b  000f245c..000f245f  000f2471..000f2473  000f2475..000f2477
000f248e..000f2491  000f24eb..000f24ed  000f251c..000f251e  000f2820..000f2824
000f2829..000f282b  000f2f5d..000f2f61  000f3394..000f3396  00122079..0012207b
00122081..00122083  001220a8..001220ab  001220b9..001220bb  001220bd..001220bf
001220cd..001220cf  001220d1..001220d3  001220d5..001220d7  001220e0..001220e3
00139640..00139642  0013966a..0013966e  00139673..0013967f  001398cc..001398d2
001398f6..001398fa  001398ff..0013990b  00143131..00143133  00143148..0014314a
0017211e..00172120  00172122..00172124  00172126..00172128  0017212a..0017212c
0017213b..0017214d  00183109..0018310b  00183111..00183113  001a4f30..001a4f32
001a4f63..001a4f65  001a72c4..001a72c6  001d7915..001d79e1  001da0d6..001da0d8
001dcdb1..001dcdb3  001dfbb4..001dfbb6  001e4146..001e4148  001e414a..001e414c
001e4159..001e4164  001e4169..001e416b  001e416d..001e4170  001e417e..001e4180
001e418a..001e418c  001e4192..001e4194  001e41c0..001e41c2  001e41d3..001e41d5
001e41ef..001e41f3  001e420f..001e4213  001e4c10..001e4c18  001e4c1d..001e4c20
001e4c25..001e4c2c  001e4c31..001e4c34  001e4c36..001e4c3c  001e63a9..001e63ab
001e63ad..001e63af  001e63b1..001e63b7  001e63b9..001e63bf  001ec64c..001ec650
001ec651..001ec699  001ec6ed..001ec6ef  001ef548..001ef54c  001ef551..001ef554
001ef556..001ef558  001ef55a..001ef560  001ef561..001ef564  001f4b26..001f4b28
001f4b42..001f4b44  001f4b46..001f4b48  001f4b56..001f4b58  001f4b6e..001f4b70
001f4b75..001f4b78  001f4b79..001f4b7c  001f4b7e..001f4b80  001f4b82..001f4b84
001f4b85..001f4b87  001f4b89..001f4b8b  001f4b9a..001f4b9c  001f4ba6..001f4ba8
001f4baa..001f4bac  001f4bc2..001f4bc8  001f4bca..001f4bcc  001f4bce..001f4bd0
001f4bd2..001f4bd4  001f4bed..001f4bf0  001f4bf5..001f4bfc  001f4c02..001f4c04
001f4c05..001f4c0c  001f4c12..001f4c18  001f4c1a..001f4c1c  001fb4b2..001fb4b4
001fb4ba..001fb4bc  001fb4ca..001fb4cc  001fb4d2..001fb4d4  001fb4d6..001fb4d8
001fb4da..001fb4e2  0025ead5..0025ead7  00260689..0026068b  00260691..00260693
00260695..00260697  00270c32..00270c38  0027ce24..0027ce27  0027ce29..0027ce2b
0027ce32..0027ce34  0031d689..0031d68b  0031d68d..0031d68f  0031d691..0031d693
0032f0a4..0032f0a6  0032f102..0032f104  0032f108..0032f160  0032f16b..0032f16d
0032f173..0032f175  0032f177..0032f179  0033781c..0033781e  00337834..00337836
00337838..0033783a  00338960..00338962  0034d1a8..0034d1aa  003508d9..003508db
003508dd..003508df  00359c45..00359c47  00359c49..00359c4b  00359c4d..00359c4f
00359c51..00359c53  00459088..0045908a  0048119d..0048119f  004811d8..004811da
004815c0..004815c2  004815d8..004815da  00493845..00493847  004a2765..004a2767
004a27c9..004a27cb  004a27cd..004a27cf  004a27d5..004a27d7  004a27e9..004a27eb
004a27f1..004a280d  004a2811..004a2813  004a2815..004a281d  004a2826..004a282e
004a2834..004a2838  004a2841..004a2843  004a2869..004a287d  004a287f..004a289d
004a289f..004a28a1  004a28de..004a28ea  004a28ef..004a28f9  004a28fb..004a2901
004a2903..004a2909  004a2d30..004a2d32  004a2d9c..004a2d9e  004aea74..004aea76
004b39c8..004b39cc  004b39d1..004b39d3  004b41e0..004b41e2  004b4201..004b4203
004c2809..004c280b  004c280d..004c280f  004c2815..004c2817  004c2819..004c281b
004c2829..004c282b  004c2839..004c283b  004c2845..004c2847  004c2849..004c284b
004c284d..004c284f  004c2851..004c2853  004c2855..004c2857  004c2859..004c285b
004c285d..004c285f  004c2869..004c286b  004c2875..004c2877  004c2879..004c287b
004c2881..004c2883  004c2885..004c2887  004c2889..004c288b  004c3c60..004c3c62
004c3c81..004c3c83  004c40fd..004c40ff  004c9720..004c9722  004c975d..004c9779
004cd6cd..004cd6cf  004cd6d5..004cd6d7  004cd6f8..004cd6fa  004cf435..004cf437
004d35c9..004d35cb  004d35d1..004d35d3  004d9305..004d930a  004d9319..004d9325
004e8b8c..004e8b8e  004f5280..004f5282  0059c9e0..0059c9e2  0059c9e5..0059c9e9
0059c9f1..0059c9f7  0059ca09..0059ca0d  0059ca1d..0059ca1f  0059ca21..0059ca23
0059ca25..0059ca2b  005b03a0..005b03a2  005d49bc..005d49be  005d49dd..005d49fd
005e3f90..005e3f92  005e3fe5..005e3fe7  005e3fe9..005e3feb  005e3fed..005e3fef
005e3ff1..005e3ff3  005e3ff5..005e3ff7  005e3ff9..005e3ffb  005e3ffd..005e3fff
005ec880..005ec882  005ec885..005ec887  005ec891..005ec893  005ec895..005ec897
005ec89d..005ec89f  005ed18d..005ed18f  005f06ec..005f06ef  005f0715..005f0717
005f071d..005f071f  005f0725..005f0727  005fa470..005fa476  0060cac2..0060cac4
0060cac6..0060cac8  0060caca..0060cacc  0060cace..0060cad0  0060cad2..0060cad4
0060cad6..0060cadc  0061fd9a..0061fd9c  0061fd9e..0061fda0  0061fda6..0061fda8
0061fdaa..0061fdac  0061fdae..0061fdb0  00642ca2..00642ca4  00642ce6..00642cea
00642dd0..00642dd2  0066dbcd..0066dbcf  0066dbd5..0066dbd7  0066dbdd..0066dbdf
0066dbe5..0066dbe7  0066dbed..0066dbef  0066dbf5..0066dbf7  0066dbf9..0066dbfb
0066dc05..0066dc07  0067d2bd..0067d2bf  00682379..0068237b  006823a1..006823a3
006838b0..006838b3  006838b9..006838bb  006838cd..006838cf  006838d8..006838da
006838e1..006838e3  006c1e4d..006c1e4f  006c1e59..006c1e5b  006c1e6d..006c1e6f
006c20c9..006c20cb  006c20cd..006c20cf  006c20d1..006c20d3  006c20d5..006c20d7
006c20d9..006c20db  006c20dd..006c20df  006c20e1..006c20e3  006c20e5..006c20e7
006c20e9..006c20eb  006c20f1..006c20f3  006c20f5..006c20f7  006c20fd..006c20ff
006c2939..006c293b  006c773d..006c7743  006c7747..006c774d  006f2ccc..006f2cce
006f739c..006f739f  006fc451..006fc471  006fc4d9..006fc501  006fc6d5..006fc6d7
006fc6dd..006fc6df  006fc6e1..006fc6e3  006fc6e5..006fc6e7  006fc6e9..006fc6eb
006fc6ed..006fc6ef  006fc6f1..006fc6f3  006fc6f5..006fc6f7  006fc749..006fc74b
006fc751..006fc753  006fc755..006fc757  006fc759..006fc75b  006fc75d..006fc75f
006fc761..006fc763  006fc765..006fc767  006fc769..006fc76b  00710749..0071074b
00759d25..00759d27  007604b8..007604ba  0076268c..0076268e  007627e5..007627e7
007627f1..007627f3  007627f8..007627fb  00762800..00762803  00762ad4..00762ad6
00769fac..00769fae  00769fc0..00769fc2  00769fc4..00769fc6  0076a03f..0076a041
0076aa00..0076aa03  0076aa08..0076aa0b  0076b2aa..0076b2ac  0076b2b2..0076b2b4
0076b2ba..0076b2bc  0076b382..0076b38c  0076b3ac..0076b3ae  0076e0dc..0076e0de
0076e0e4..0076e0e6  0076e4b0..0076e4b2  0076ee78..0076ee7a  0076ee7c..0076ee7e
0076ee80..0076ee82  0076ee84..0076ee86  0076eea0..0076eea2  0076eea8..0076eeaa
0076eec5..0076eec7  0076eef0..0076eef4  0076f42c..0076f430  0076f431..0076f434
0076f435..0076f438  0076f48d..0076f490  0077079d..0077079f  007707a5..007707a7
007707ac..007707ae  007707b0..007707b6  007707c0..007707c6  007707c8..007707ce
007707d8..007707de  007707e0..007707e6  007707e8..007707ea  007707f1..007707f3
007707f9..007707fb  00770801..00770803  00770805..00770807  0077080d..0077080f
00770819..0077081b  00770825..00770827  0077082d..0077082f  00770835..00770837
0077083d..0077083f  00770845..00770847  007716c1..007716c3  007716c5..007716c7
007716d1..007716d3  007716d9..007716db  007716dd..007716df  00771cad..00771caf
00771cb5..00771cb7  0077d2a8..0077d2aa  00796155..00796157  00796160..00796163
00796169..0079616b  00797bd0..00797bd2  007b5238..007b523a  007b5254..007b5257
007b6511..007b6517  007b6519..007b651f  007b6531..007b6533  007b6535..007b6537
007b6539..007b653f  007b6e20..007b6e22  007bc1ac..007bc1b0  007c4b1c..007c4b1e
007d40c0..007d40c2  007f1b28..007f1b2a  007f1b31..007f1b33  00806fb0..00806fb2
00806fdd..00806fe1  0080d17d..0080d17f  0080d1b5..0080d1b7  0080d1c5..0080d1c7
0080d1d1..0080d1d3  0080d689..0080d68b  0080d695..0080d697  0080d69d..0080d69f
0080d6a5..0080d6c3  0080d6c7..0080d6d9  0080d6db..0080d715  00820ab4..00820abc
00820abd..00820abf  00820ac5..00820ac7  00820ac9..00820acb  00820ad5..00820ad7
00820ada..00820adc  00820ade..00820ae0  00820ae2..00820ae4  00820ae6..00820ae8
00820aea..00820aec  00820aee..00820af0  00820af2..00820af4  00820af6..00820af8
00820afa..00820afc  00820afe..00820b00  00820b2a..00820b2c  00820b3e..00820b40
008233c6..008233c8  008233ca..008233cc  00833c20..00833c22  008374cc..008374ce
00837c5c..00837c5f  00837fcc..00837fce  00852638..0085263a  00852679..0085267b
0086b72c..0086b72e  008785a0..008785a2  008785a4..008785a6  008785ac..008785ae
008785b8..008785ba  00878628..0087862a  00879438..0087943a  00879444..00879446
0087c708..0087c731  0087da64..0087da66  0087f370..0087f374  0087f394..0087f396
0087f398..0087f39a  00885f28..00885f2a  008866b8..008866ba  008866d4..008866d6
008866d8..008866da  008866dc..008866de  008866e0..008866e2  008867b4..008867ba
00888351..0088836b  00888378..0088838c  00888392..0088842c  00888530..00888532
00888550..00888552  00888568..00888578  0088857f..00888581  00888587..0088858a
00888597..0088859a  008885a3..008885c1  008885f0..008885f2  008885fd..008885ff
00888605..00888607  00888621..00888623  008990a4..008990a6  008990a8..008990aa
008990ac..008990b3  008990b5..008990ba  008990c2..008990ce  008990d0..008990da
0089e54c..0089e54e  0089e554..0089e556  0089e584..0089e58a  0089e5ba..0089e5bc
008a18d5..008a18d7  008a18dd..008a18df  008a18f9..008a18fb  008a1904..008a1906
008a190d..008a190f  008a1915..008a1917  008a1964..008a1966  008a19b4..008a19b6
008a19b8..008a19bb  008a19c5..008a19c7  008a19cd..008a19cf  008a19d1..008a19d3
008a19d5..008a19d7  008a19d9..008a19db  008a19e1..008a19e3  008a19ed..008a19ef
008a19fd..008a19ff  008a1a01..008a1a03  008a1a05..008a1a07  008a1a30..008a1a32
008a1a3d..008a1a3f  008a1a41..008a1a43  008a1a63..008a1a65  008a1a7b..008a1a7e
008a1a86..008a1a88  008a3838..008a383a  008a3848..008a384c  008a79b5..008a79cb
008a79d1..008a79e5  008a7a32..008a7a4a  008a7a51..008a7a61  008b1158..008b115a
008b398c..008b398e  008b61e5..008b61e7  008b61fd..008b61ff  008b6205..008b6207
008b6209..008b620b  008b620d..008b620f  008b6211..008b6213  008b6215..008b6217
008b621d..008b621f  008b6221..008b6223  008b622d..008b622f  008b6235..008b6237
008b6239..008b623b  008b623d..008b623f  008b6461..008b6467  008b6469..008b646f
008b6474..008b6476  008b66dc..008b66de  008b670c..008b670e  008b861c..008b861e
008b8620..008b8622  008b863f..008b868f  008b8691..008b86ad  008b8fa4..008b8fa6
008b8fc5..008b9017  008b9019..008b9035  008b905b..008b90ab  008b90ad..008b90c9
008bdb4e..008bdb8e  008bdb90..008bdbf6  008bdbf9..008bdbfd  008bdc05..008bdc07
008bdc09..008bdc0b  008bdc19..008bdc1b  008bdc1d..008bdc1f  008bdc25..008bdc27
008bdc31..008bdc33  008beeec..008beeee  008beefc..008bef2e  008bef33..008befaf
008befc0..008befc3  008befd8..008befde  008befe0..008befe2  008bf00e..008bf010
008cae24..008cae26  008cae38..008cae3a  008cae9b..008cae9d  008caea6..008caeac
008cc420..008cc422  008cc464..008cc466  008cc4e7..008cc4ed  008cc4fc..008cc4fe
008cc506..008cc508  008cc564..008cc566  008cc568..008cc56a  008cddb4..008cddb6
008cddc4..008cddc6  008cddcc..008cddcf  008cddd1..008cddd3  008cdde1..008cdde3
008cddf9..008cddfb  008cddfd..008cddff  008cde01..008cde03  008cde05..008cde07
008cde09..008cde0b  008cde14..008cde16  008cdec0..008cdec2  008cdecc..008cdedb
008cdeea..008cdeec  008cdef1..008cdf00  008cdf0a..008cdf0c  008cdf27..008cdf29
008cdf2f..008cdf32  008cdf3b..008cdf40  008cdf47..008cdf4a  008d1290..008d1292
008d169d..008d169f  008d16a8..008d16aa  008d16b0..008d16b3  008d16b9..008d16bb
008d20d8..008d20da  008d3f10..008d3f12  008d3f34..008d3f36  008e90e5..008e90e7
008e90eb..008e90ed  008e90ef..008e90f1  008e90f8..008e9104  008e9109..008e910d
008efcbc..008efcbe  008efcc0..008efcc2  008efcd8..008efcda  008efcdc..008efcde
008f2ce4..008f2ce6  008f6ea0..008f6ea2  008f8ebd..008f8ec3  008f8fc4..008f8fc6
008f8fcd..008f8fe9  008fd9c8..008fd9cb  008fd9d8..008fd9dc  0090ee31..0090ee33
009227dd..009227df  009227e1..009227e3  009227e9..009227eb  009227f9..009227fb
00923039..0092303b  0092d861..0092d863  0092d869..0092d86b  0092d871..0092d873
0092f2a5..0092f2a7  0092f2a9..0092f2ab  0092f2ad..0092f2af  00930829..0093082b
0093083d..0093083f  00930841..00930843  00930855..00930857  00932a14..00932a18
00946094..00946097  00949301..00949305  00949311..00949323  00958705..00958707
0095870d..0095870f  00958711..00958713  00958715..00958717  00958719..0095871b
00963f39..00963f3b  00963f3d..00963f3f  00963f41..00963f43  00963f45..00963f47
00963f49..00963f4b  00963f4d..00963f4f  00963f51..00963f53  00964101..00964103
00964109..0096410b  0096410d..0096410f  009646d0..009646d2  00966139..0096613b
0096614d..0096614f  00966151..00966153  009662a5..009662ab  009662b1..009662b3
009662b5..009662b7  009662bd..009662c3  00968279..0096827b  0096be48..0096be4a
0096c1d4..0096c1d6  0096d775..0096d777  0096d77d..0096d77f  0096d785..0096d787
0096ebd0..0096ebd2  00971c6d..00971c6f  00971c71..00971c73  00971c75..00971c77
00971c79..00971c7b  00971c7d..00971c7f  00971c81..00971c83  00971c85..00971c87
00972d84..00972d86  00972fb0..00972fb2  00977fd5..00977fd7  00977fe3..00977fe5
00979114..00979116  00979c48..00979c4c  00979c8d..00979c8f  0097b991..0097b993
0097be88..0097be8a  0097f05c..0097f05e  0097f30d..0097f30f  0097f325..0097f327
0097f329..0097f345  0097f349..0097f353  0097f355..0097f35f  0097f364..0097f368
009f9ff5..009f9ff7  009fa001..009fa003  009fa005..009fa007  009fa009..009fa00b
009fa00d..009fa00f  009fa011..009fa013  009fa015..009fa017  009fa019..009fa01b
00a0c949..00a0c94b  00a0c951..00a0c953  00a0cfac..00a0cfae  00a2c4e9..00a2c4ee
00a2c769..00a2c773  00a2c775..00a2c777  00a2c779..00a2c77b  00a2c77d..00a2c77f
00a2c781..00a2c783  00a2c785..00a2c787  00a2c789..00a2c78b  00a5ab7c..00a5ab7e
00a6c7e0..00a6c7e3  00a6c7e9..00a6c7eb  00a6c7ed..00a6c7ef  00a6c7f1..00a6c7f3
00a6f159..00a6f15b  00a6f161..00a6f163  00a6f165..00a6f167  00a6f169..00a6f16b
00a79409..00a7940b  00a7e1ac..00a7e1ae  00a7e1b5..00a7e1b7  00a7e1c5..00a7e1c7
00a7e1c9..00a7e1cb  00a7e1e1..00a7e1e3  00a7e209..00a7e213  00a7e215..00a7e217
00a7e29d..00a7e29f  00a7e2a5..00a7e2a7  00a7e2ad..00a7e2af  00a7e2b5..00a7e2b7
00a7e2bd..00a7e2c6  00a7e304..00a7e306  00a7f4ad..00a7f4b7  00a7f4b9..00a7f4e9
00a8d6f5..00a8d6f7  00a8d6f9..00a8d6fb  00a8d6fd..00a8d6ff  00a8d701..00a8d703
00a8d705..00a8d707  00a8d709..00a8d70b  00a8d70d..00a8d70f  00a8dc28..00a8dc2a
00a99135..00a9913e  00a99145..00a9914a  00ab2550..00ab2552  00ab2569..00ab256b
00addde8..00adddea  00adde05..00adde07  00adde09..00adde0b  00b28441..00b28443
00b28460..00b28462  00b28e64..00b28e66  00b28e68..00b28e6f  00b28e74..00b28e7b
00b2930d..00b29317  00b3af74..00b3af76  00b3af78..00b3af7a  00b3d809..00b3d80b
00b3d80d..00b3d80f  00b3d811..00b3d813  00b3d815..00b3d817  00b3d819..00b3d81b
00b3d824..00b3d828  00b3d829..00b3d82b  00b40841..00b40843  00b43efc..00b43efe
00b4431c..00b4431e  00b4bcbc..00b4bcbe  00b4d301..00b4d303  00b4d314..00b4d317
00b4f468..00b4f46b  00b4f498..00b4f49a  00b4f4a1..00b4f4a4  00b531e0..00b531e2
00b55398..00b5539a  00b5c468..00b5c4a1  00b5f97c..00b5f97e  00b5f98c..00b5f98e
00b66f50..00b66f52  00b66f5c..00b66f66  00b66f6b..00b66f87  00b66fa9..00b66fad
00b66fb0..00b66fb4  00b66fb9..00b66fc7  00b69864..00b69866  00b7e8c0..00b7e8c2
00b7e8c4..00b7e8c6  00b86acf..00b86ad3  00b8d159..00b8d15f  00b8d179..00b8d17b
00b9c09c..00b9c09e  00bc267e..00bc268e  00bc2690..00bc2694  00c79d20..00c79d22
00c79d28..00c79d2c  00c79d54..00c79d56  00c79d5e..00c79d78  00c79d7d..00c79d7f
00c79d84..00c79d8a  00c79d92..00c79d98  00c79da6..00c79dae  00c7a2fc..00c7a2fe
00c7a33e..00c7a358  00c7a35d..00c7a35f  00c7a364..00c7a36a  00c7a372..00c7a378
00c7a386..00c7a38e  00c87f3e..00c87f58  00c87f5d..00c87f5f  00c87f64..00c87f6a
00c87f72..00c87f78  00c87f86..00c87f8e  00c9bdc0..00c9bdc6  00c9bdd2..00c9bdd4
00c9bea5..00c9bea7  00c9e0b9..00c9e10d  00c9e111..00c9e113  00c9e4d4..00c9e4d6
00ca1ce1..00ca1ce3  00ca1ce5..00ca1ce7  00ca1ce9..00ca1ceb  00ca1cf5..00ca1d25
00ca1d2f..00ca1d35  00ca1d50..00ca1d54  00ca1d81..00ca1d83  00ca1de9..00ca1deb
00ca1ded..00ca1def  00ca1df1..00ca1df3  00ca1df5..00ca1df7  00ca1dfd..00ca1dff
00ca1e01..00ca1e03  00ca1e05..00ca1e07  00ca1e09..00ca1e0b  00ca1e0d..00ca1e0f
00ca1e15..00ca1e17  00ca1e19..00ca1e1b  00ca2e28..00ca2e2a  00ca2eab..00ca2ead
00ca2ecd..00ca2ecf  00ca2ed5..00ca2ed7  00ca4379..00ca437b  00ca437d..00ca437f
00ca6720..00ca6722  00ca6769..00ca676f  00ca67c1..00ca67c3  00d04128..00d0412a
00d04161..00d04163  00d04165..00d04167  00d04169..00d0416b  00d04171..00d04173
00d04179..00d0417b  00d04185..00d04187  00d0418d..00d0418f  00d04195..00d04197
00d04199..00d0419b  00d0419d..00d0419f  00d13fc9..00d13fcb  00d27488..00d2748e
```

</details>
