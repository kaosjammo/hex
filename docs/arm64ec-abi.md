# HEX · Wine ARM64EC emulator ABI

**Target** — an AMD64 process on AArch64 Wine, with ARM64EC ntdll and an emulator named `hex.dll`. Source baseline is [wine-mirror/wine master, 4b6832c74120862389b8a273a68a00efd1fbc288](https://github.com/wine-mirror/wine/tree/4b6832c74120862389b8a273a68a00efd1fbc288) (committed 23 December 2026). All Wine line numbers below refer to that commit. This is a source contract and header layout check. A downstream Proton build or a running HEX binary needs separate qualification.

**Start here.** Build a PE32+ ARM64EC DLL with an AMD64 image header, CHPE metadata and three directly executable AArch64 dispatch exports. Install it as `C:\windows\system32\hex.dll`. Set the 64-bit registry default value below. Implement the two unguarded C calls and three dispatch paths first. Wine has no `BTCpuSimulate` call in this interface. Ordinary program entry and context resumption reach the emulator by different routes.

## 1. Image selection and binding

[`dlls/ntdll/loader.c`, lines 4267–4303](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/loader.c#L4267-L4303) runs under `__arm64ec__`. [`dlls/ntdll/unix/unix_private.h`, lines 98–102](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/unix_private.h#L98-L102) identifies this mode by native ARM64 and an AMD64 main image.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\Software\Microsoft\Wow64\amd64]
@="hex.dll"
```

* Wine opens `\Registry\Machine\Software\Microsoft\Wow64\amd64` case-insensitively with `KEY_READ | KEY_WOW64_64KEY`, then queries the **unnamed** value as `KeyValuePartialInformation`. Only `REG_SZ` on a successful query replaces the filename. Use a NUL-terminated UTF-16 basename. There is no `HODLL` environment lookup or named value here. Wine appends the data to a fixed System32 prefix. It neither expands environment variables nor treats the data as a full path.
* Default is `C:\windows\system32\xtajit64.dll`, also seeded by [`loader/wine.inf.in:404`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/loader/wine.inf.in#L404). The query buffer is 16 ULONGs, 64 bytes including the 12-byte header. At most 25 UTF-16 code units plus NUL fit. The destination is 64 WCHARs. A failed query or wrong type leaves the default. A failed load of the selected image or nonzero initialisation status terminates the process. There is no retry with the default.
* `load_dll(NULL, module, 0, &wm, FALSE)` uses the normal DLL loader. `arm64ec_process_init(wm->ldr.DllBase)` follows immediately. It runs under loader initialisation **before** the explicit kernel32 load, main import fixup, initial thread TLS allocation and normal process attach. Keep early code independent of CRT setup, DllMain, general TLS and guest execution. See [loader.c:4475–4576](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/loader.c#L4475-L4576).

### What the final PE must contain

[Microsoft’s image identification guidance](https://learn.microsoft.com/en-us/windows/arm/arm64ec#identifying-arm64ec-binaries-and-apps) distinguishes object files from linked images. The Wine checks are in [`dlls/ntdll/ntdll_misc.h:40–50`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/ntdll_misc.h#L40-L50), [loader.c:2484–2511](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/loader.c#L2484-L2511), [loader.c:2731](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/loader.c#L2731) and [`dlls/ntdll/unix/virtual.c:3049–3069`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/virtual.c#L3049-L3069).

| Candidate | Consequence for HEX |
|---|---|
| ARM64EC final PE, Machine `0x8664`, valid CHPE v2 data | Recommended. The AMD64 view contains native EC code ranges. |
| Dual ARM64X PE, Machine `0xaa64` with hybrid metadata and dynamic fixups | Wine can apply ARM64X fixups for an AMD64 view, reread Machine and register its EC ranges. Verify the resulting view as above. |
| Ordinary pure ARM64 `0xaa64` code DLL | Fails the normal AMD64 compatibility test without hybrid metadata. No special pure ARM64 load occurs for the emulator. |
| Ordinary x64 `0x8664` without CHPE | Can pass the machine test. Unusable here because the redirect helper dereferences metadata and the emulator must run natively before guest execution is available. |
| `0xa641` ARM64EC object identifier | Do not stamp this onto a final DLL. Wine defining a constant for it does not make it the linked image format. |

**Resolver.** [`dlls/ntdll/signal_arm64ec.c`, hereafter **EC**, lines 177–249](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L177-L249) uses [`RtlFindExportedRoutineByName` in loader.c:1111–1131](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/loader.c#L1111-L1131). It looks up exact PE names, rejects forwarded exports, and returns a raw address or NULL. Ordinal-only and decorated-only names will not work.

1. The three dispatch addresses in section 2 are used **raw**. Their EAT RVAs must reach executable AArch64 instructions directly. An ordinary generated x64 fast-forward stub here would be entered as AArch64. Inspect the linked EAT and disassemble its targets.
2. For all 17 typed entries, Wine binary-searches the image’s sorted `{u32 Source,u32 Destination}` pairs using the export RVA. A hit substitutes `base + Destination`. A miss leaves the raw address. Use a redirected EC destination for an x64 stub, or an already native export. Wine reads `metadata->RedirectionMetadata` and count before checking the function pointer. Supply valid metadata even if some names are omitted.
3. [EC:270–339](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L270-L339) obtains the relocated **VA** at `IMAGE_LOAD_CONFIG_DIRECTORY64 + 0xc8`. [`include/winnt.h:4793–4851`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winnt.h#L4793-L4851) and [`tools/winebuild/spec32.c:700–756`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/tools/winebuild/spec32.c#L700-L756) give this v2 metadata layout. Every field is a 32-bit word. Offsets are hexadecimal. Address fields below are image-relative RVAs.

| Offset | Fields in order |
|---|---|
| 00–10 | Version = 2, CodeMap, CodeMapCount, CodeRangesToEntryPoints, RedirectionMetadata |
| 14–24 | dispatch_call_no_redirect, dispatch_ret, dispatch_call, dispatch_icall, dispatch_icall_cfg |
| 28–34 | AlternateEntryPoint, AuxiliaryIAT, CodeRangesToEntryPointsCount, RedirectionMetadataCount |
| 38–44 | GetX64InformationFunctionPointer, SetX64InformationFunctionPointer, ExtraRFETable, ExtraRFETableSize |
| 48–50 | dispatch_fptr, AuxiliaryIATCopy, helper0 |
| 54–70 | helper1 through helper8. Winebuild uses helper0/1 for auxiliary delay IAT and copy, helper2 for image flags. Total size `0x74`. |

The dispatch RVAs identify **pointer slots**, eight bytes each. Keep all populated slots in the section containing `__os_arm64x_dispatch_call`. Wine changes its protection, writes nonzero in-section slots and restores protection. The emulator’s own [load config is processed during loading](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/loader.c#L2282), before Wine resolves its three helpers. Avoid relying on those slots in HEX itself being populated later.

## 2. Entire emulator export surface

[EC:50–67](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L50-L67) declares these 17 function pointers. The declarations below give their exact types with descriptive parameter names. `WINAPI` means the Windows ARM64EC procedure ABI at the native destination. These fixed integer/pointer arguments use x0 upwards, narrow values use the low bits, and scalar results use w0. `BOOLEAN` is u8, `BOOL`, `LONG` and `NTSTATUS` are i32, `UINT` and `ULONG` are u32, `SIZE_T`, handles and pointers are 64-bit. `CONTEXT` here is AMD64. Use a matching EC target or EC assembly shims, C layouts and no Rust unwinding across the boundary.

```c
// Unguarded when their paths are reached
BOOLEAN  WINAPI BTCpu64IsProcessorFeaturePresent(UINT feature);
void     WINAPI BeginSimulation(void);

// Null-checked
NTSTATUS WINAPI ProcessInit(void);
NTSTATUS WINAPI ThreadInit(void);
void     WINAPI ProcessTerm(HANDLE process, BOOL post, NTSTATUS status);
void     WINAPI ThreadTerm(HANDLE thread, LONG exit_code);
void     WINAPI UpdateProcessorInformation(SYSTEM_CPU_INFORMATION *info);
void     WINAPI ResetToConsistentState(EXCEPTION_RECORD *rec, CONTEXT *guest,
                                        ARM64_NT_CONTEXT *host);
void     WINAPI BTCpu64FlushInstructionCache(const void *addr, SIZE_T size);
void     WINAPI FlushInstructionCacheHeavy(const void *addr, SIZE_T size);
void     WINAPI BTCpu64NotifyMemoryDirty(void *addr, SIZE_T size);
void     WINAPI BTCpu64NotifyReadFile(HANDLE file, void *buffer, SIZE_T length,
                                       BOOL post, NTSTATUS status);
NTSTATUS WINAPI NotifyMapViewOfSection(void *reserved1, void *base, void *reserved3,
                                       SIZE_T size, ULONG alloc, ULONG protect);
void     WINAPI NotifyUnmapViewOfSection(void *addr, BOOL post, NTSTATUS status);
void     WINAPI NotifyMemoryAlloc(void *addr, SIZE_T size, ULONG type, ULONG protect,
                                   BOOL post, NTSTATUS status);
void     WINAPI NotifyMemoryFree(void *addr, SIZE_T size, ULONG type,
                                  BOOL post, NTSTATUS status);
void     WINAPI NotifyMemoryProtect(void *addr, SIZE_T size, ULONG new_protect,
                                     BOOL post, NTSTATUS status);
```

The remaining **three** exports have no C prototype in Wine. [`ntdll_misc.h:171–184`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/ntdll_misc.h#L171-L184) declares pointer variables of type `void *`. Implement assembly transfers. A compiler prologue can destroy the live argument registers, LR or SP before Rust sees them.

| PE name | Wine destination slot | Requirement and transfer |
|---|---|---|
| `ExitToX64` | `__os_arm64x_dispatch_call_no_redirect` | Required for EC→guest calls. x9 = guest target, LR = continuation following `blr x16`. Transfer to guest with a return address. Normal integer result returns to the continuation in x8, floating result in v0. |
| `RetToEntryThunk` | `__os_arm64x_dispatch_ret` | Required for guest→EC→guest returns. Entry thunk tail-branches here with guest continuation in LR and converted results. Resume that address. |
| `DispatchJump` | `__os_arm64x_dispatch_fptr` | Required when a signature-less forwarding thunk uses this slot. Tail transfer, preserving argument state. Microsoft describes `__os_arm64x_x64_jump` with x9 = target. The correspondence to Wine’s differently named slot is an inference. Wine supplies no typed call site for it. Validate against emitted adjustor thunks. |

There is no upfront completeness check. Missing unguarded or dispatch targets fail at use. A null-checked hook can still be essential for correct translation, notably reset and code invalidation. **Do not substitute 32-bit WoW64 exports.** [`dlls/wow64/syscall.c:1019–1046`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/wow64/syscall.c#L1019-L1046) resolves `BTCpuSimulate`, `BTCpuResetToConsistentState`, `BTCpuGetContext`, `BTCpuSetContext`, `BTCpuFlushInstructionCache2` and various `BTCpuNotify*` and `BTCpuUpdateProcessorInformation` names for a different ABI. Neither `BTCpuGetBtbError` nor `BTCpuTurboThunkControl` is requested by EC ntdll. There are no separate `CallChecker` or `ExitThunk` emulator exports.

### Lifecycle and callback effects

* [EC:199–264](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L199-L264) publishes the process info, records 16 original exception-thunk bytes and enters the syscall callback guard. Optional `ProcessInit()` must return **zero** to proceed. Wine calls `BTCpu64IsProcessorFeaturePresent(i)` for every `i=0..63`, caches each byte, creates a `0x4000` shared work list, then calls optional `ThreadInit()`. Initial thread failure or work-list failure also aborts loading. The guard is cleared and all three final checkers are installed. Wine suppresses nested guarded syscall callbacks when InSyscallCallback is already nonzero. The CPU information and reset paths have no such guard. Subsequent threads call `ThreadInit` under the guard before the skip-attach check. [loader.c:4523–4534](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/loader.c#L4523-L4534) discards that return status.
* Return feature availability as 0 or 1, consistent with guest CPUID and instruction support. [EC:1848–1886](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L1848-L1886) uses shared data for its ARM feature subset, including some common features. [PROCESSOR_FEATURE_MAX](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/ddk/wdm.h#L1365) is 64. `UpdateProcessorInformation` modifies the successful `SystemCpuInformation` result in place. Report AMD64 architecture (9), preserve MaximumProcessors and supply coherent level, revision and feature bits. See [`dlls/ntdll/tests/wow64.c:2253–2336`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/tests/wow64.c#L2253-L2336) for expectations and todo cases.
* [EC:874–932](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L874-L932) calls `ProcessTerm` only for a **NULL** process handle, before and, if the syscall returns, after `NtTerminateProcess`. Its last argument is syscall status, never the process exit code. `ThreadTerm` receives the actual handle and exit code once before `NtTerminateThread`, potentially targeting another thread. Do not assume success, a matching post call or a final callback for every thread.
* [EC:629–932](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L629-L932) uses `(post=FALSE,status=0)` before and `(TRUE,actual_status)` after alloc, free, protect, unmap and read. All void callbacks communicate through side effects. Address and size are values at each phase, possibly changed by the syscall. For null-base commit Wine adds reserve. Alloc, free and protect cover local operations, with remote equivalents queued. Unmap is local only. Read reports requested length, including for a pending read. It does not guarantee completion or bytes transferred.
* Map is post-only, after an NT-successful current-process map, with non-null `Tib.ArbitraryUserPointer` and successful `SectionImageInformation` query. Arguments are `(NULL,base,NULL,size,alloc,protect)`. Return `STATUS_SUCCESS` to accept. A negative status causes unmap and replaces the map result. This is not a general mapping feed.
* [EC:993–1055](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L993-L1055) handles queued flushes. [EC:697–708](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L697-L708) also calls the ordinary flush on successful local flush. Dirty denotes queued cross-process memory write. Heavy flush can carry a range or `(NULL,0)` for a global flush with queued entries discarded. At safe points service `ProcessPendingCrossProcessEmulatorWork` to drain remote notifications. That routine calls the hooks directly. Do not assume all callbacks run under the recursion guard or that they cover every guest store.
* `ResetToConsistentState` is optional to the loader and receives mutable, borrowed pointers. Its return type is void. See section 6 for the recovery obligations.

## 3. Per-thread state and exact layouts

Offsets in the following tables are hexadecimal. All accesses are little-endian. [`include/winternl.h:306–375`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winternl.h#L306-L375), [PEB fields](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winternl.h#L471-L480), [TEB fields](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winternl.h#L587-L603), [`dlls/ntdll/unix/thread.c:1252–1275`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/thread.c#L1252-L1275) and [EC:75–107](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L75-L107) are authoritative.

```asm
ldr x16, [x18, #0x1788]   // CHPE_V2_CPU_AREA_INFO *
ldr x17, [x16, #0x18]     // ARM64EC_NT_CONTEXT *
```

These scratch loads are illustrative. Capture x16/x17 first when preserving the complete register overlay. x18 is the fixed Windows TEB, also the guest GS base. `*(TEB+0x60)` is the PEB.

| CPU area | Width | Name and use |
|---|---|---|
| 00 | u8 | InSimulation, set to 1 by Wine on redirected resume |
| 01 | u8 | InSyscallCallback, owned by Wine’s recursion guard |
| 02 | 6 bytes | padding |
| 08 | u64 | EmulatorStackBase, high end |
| 10 | u64 | EmulatorStackLimit, low bound |
| 18 | pointer | ContextAmd64 |
| 20 | pointer | SuspendDoorbell, nullable pointer to u32 |
| 28 | u64 | LoadingModuleModflag |
| 30, 38, 40, 48 | pointers | EmulatorData[0..3] |
| 50 | u64 | EmulatorDataInline, **start of Wine’s default extended context storage** |

`sizeof(CHPE_V2_CPU_AREA_INFO)=0x58`, alignment 8. Wine requests a separate `0x40000` emulator stack for each thread, places the area at `stack.DeallocationStack`, sets the limit to `stack.StackLimit + page_size` and points ContextAmd64 at `area + 0x50`. Use the actual pointer. Overwriting the inline field can corrupt the first home slot. Wine recognises 8-byte-aligned frames within the normal stack or inclusive emulator bounds. Keep native SP 16-byte aligned. The allocation does not automatically switch SP at every entry. HEX must save guest RSP before using a private stack, respect both ends and avoid resetting a live nested stack.

`*(PEB+0x338)` points at `CHPEV2_PROCESS_INFO`, placed at `PEB + 1` in typed pointer arithmetic. Size `0x20`. Fields are `00 u32 Wow64ExecuteFlags`, `04 u16 NativeMachineType=0xaa64`, `06 u16 EmulatedMachineType=0x8664`, `08 HANDLE SectionHandle`, `10 ptr CrossProcessWorkList`, `18 ptr unknown`. The list has two 8-byte headers at 00 and 08 (first and counter as u32), four reserved u64s at 10, then `0x28`-byte entries at 30 with u32 next/id, u64 address/size and four u32 args. Leave queue ownership to ntdll. `*(PEB+0x368)` is EcCodeBitMap.

### ARM64EC_NT_CONTEXT and live register mapping

[`include/winnt.h:2055–2159`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winnt.h#L2055-L2159) defines a `0x4d0`-byte, 16-byte-aligned union with `AMD64_CONTEXT AMD64_Context` at offset zero. [`dlls/ntdll/unwind.h:57–250`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unwind.h#L57-L250) implements conversion. The [Microsoft ABI register tables](https://learn.microsoft.com/en-us/cpp/build/arm64ec-windows-abi-conventions?view=msvc-170#register-mapping) specify preservation. These aliases describe transferable architectural state. They do not prescribe how HEX allocates host registers inside a translated block.

| Offset | AMD64 field | EC register | At a normal EC call |
|---|---|---|---|
| 078 | RAX | x8 | volatile, guest integer return |
| 080 | RCX | x0 | volatile, EC integer return |
| 088 | RDX | x1 | volatile |
| 090 | RBX | x27 | preserved |
| 098 | RSP | sp | preserved across balanced calls |
| 0a0 | RBP | x29 / fp | preserved |
| 0a8 | RSI | x25 | preserved |
| 0b0 | RDI | x26 | preserved |
| 0b8 | R8 | x2 | volatile |
| 0c0 | R9 | x3 | volatile |
| 0c8 | R10 | x4 | volatile, special use at entry |
| 0d0 | R11 | x5 | volatile |
| 0d8, 0e0, 0e8, 0f0 | R12, R13, R14, R15 | x19, x20, x21, x22 | preserved |
| 0f8 | RIP | pc | instruction pointer |

All above slots are u64. Remaining fields are below. Wine prefixes most AMD64-only overlay names with `AMD64_`.

| Offset | Type and contents |
|---|---|
| 000–02f | six u64 P1Home through P6Home |
| 030, 034 | u32 ContextFlags, u32 MxCsr_copy (AMD64 MxCsr) |
| 038–043 | six u16 segment selectors CS, DS, ES, FS, GS, SS |
| 044 | u32 EFlags |
| 048–077 | six u64 Dr0, Dr1, Dr2, Dr3, Dr6, Dr7 |
| 100, 102, 104, 105, 106 | u16 ControlWord, u16 StatusWord, u8 TagWord, u8 Reserved1, u16 ErrorOpcode |
| 108, 10c, 10e | u32 ErrorOffset, u16 ErrorSelector, u16 Reserved2 |
| 110, 114, 116 | u32 DataOffset, u16 DataSelector, u16 Reserved3 |
| 118, 11c | u32 MxCsr, u32 MxCsr_Mask |
| 120–19f | eight 16-byte FloatRegisters slots, detailed below |
| 1a0–29f | `V[i] = XMMi` at `0x1a0 + 16*i`, i = 0…15, 128 bits each |
| 2a0–2ff | 96 reserved bytes |
| 300–49f | 26 × 16-byte VectorRegister, separate from the XMM array |
| 4a0, 4a8 | u64 VectorControl, DebugControl |
| 4b0, 4b8, 4c0, 4c8 | u64 LastBranchToRip, LastBranchFromRip, LastExceptionToRip, LastExceptionFromRip |

* At `0x120 + 16*i`, low u64 of x87 physical slots 0…7 (MM0…7) holds **x30/LR, x6, x7, x9, x10, x11, x12, x15** respectively. At +8, u16 holds bits `16*(i%4)` through `16*(i%4)+15` of x16 for slots 0…3 or x17 for slots 4…7. At +10 and +12 decimal are reserved u16 and u32. x6, x7, x9–12, x15–17 are volatile. LR is the link register, overwritten by BL/BLR and saved by a non-leaf callee as needed. Preserve the guest x87 state separately when temporarily repurposing these registers.
* x13, x14, x23, x24, x28 and v16–31 are unavailable to ordinary EC code. x18 stays fixed. Wine’s reverse conversion zeros those five unmapped GPRs and the intermediate X18 field. This is not permission to overwrite the live TEB register.
* v0–5 are volatile in both conventions. v6–7 are EC-volatile. Only the low 64 bits of v8–15 are EC-preserved. x64 requires the **full** XMM6–15 to survive. The entry thunk bridges this difference. FPCR control is preserved, FPSR status is volatile.
* Wine converts CPSR bits 31,30,29,28,21 to EFLAGS bits 7,6,0,11,8 (SF,ZF,CF,OF,TF), starting at `0x202`, with the reverse mapping on restore. No conversion of PF, AF or DF. Preserve complete guest flags within HEX and account for subtraction borrow semantics when lowering instructions. Wine seeds CS/DS/ES/FS/GS/SS as `33/2b/2b/53/2b/2b` hex and zeroes the base context before conversion.
* Wine writes both MXCSR copies, reads `+0x118` on restore. MXCSR bits 0…5 map to FPSR bits 0,7,1,2,3,4. Bit 6 maps to FPCR 19. Bits 7…12 map **inverted** to FPCR 8,15,9,10,11,12. Bits 13,14,15 map to FPCR 23,22,24. Keep both copies synchronised.

### Extended storage and exception arguments

[EC:41–48](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L41-L48) and [EC:1294–1328](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L1294-L1328) use a **`0x670`-byte** `struct xcontext`. A replacement ContextAmd64 allocation of only `0x4d0` bytes will overflow.

* `+0x000` is the base context, flags `CONTEXT_AMD64_FULL | CONTEXT_AMD64_XSTATE = 0x0010004b`. `+0x4d0` is [`CONTEXT_EX`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winnt.h#L1725-L1747) of size `0x20`. At relative 00, 08, 10 are All, Legacy, XState chunks, each `{i32 Offset, u32 Length}`. Relative 18 is an alignment u64. Every offset is relative to the **start of CONTEXT_EX**.
* The backing array starts at `+0x4f0`. Round its absolute address up to 64 bytes. Legacy is `(-0x4d0,0x4d0)`, XState is `(aligned_address - &c_ex,0x140)`, All is `(-0x4d0,0x4d0 + XState.Offset + 0x140)`. XSTATE holds u64 Mask at 00, u64 CompactionMask at 08, six reserved u64s at 10 and 16 high YMM halves at 40. Wine enables only mask bit 2 when available, clears compaction and reserved fields, and transports YMM0–15 high halves via native V16–31. This is a Wine context transport detail. Do not use those registers as EC temporaries. Recompute alignment and offsets when relocating a buffer. Access extensions only when flags and lengths permit.
* [`ARM64_NT_CONTEXT`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winnt.h#L1997-L2053) is `0x390`, aligned 16. Fields are u32 ContextFlags/Cpsr at 000/004, u64 X[i] at `008 + 8*i` for i=0…30 (Fp 0f0, Lr 0f8), u64 Sp 100, Pc 108, 32 × 128-bit V at 110, u32 Fpcr/Fpsr at 310/314, u32 Bcr[8] 318, u64 Bvr[8] 338, u32 Wcr[2] 378, u64 Wvr[2] 380.
* [`EXCEPTION_RECORD`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winnt.h#L3031-L3042) is `0x98`. u32 code/flags at 00/04, pointers to chained record and faulting instruction at 08/10, u32 NumberParameters at 18, four padding bytes, 15 u64 ExceptionInformation entries at 20. [`SYSTEM_CPU_INFORMATION`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winternl.h#L2922-L2928) is `0x0c`. Four u16 fields at 00/02/04/06 hold ProcessorArchitecture, ProcessorLevel, ProcessorRevision, MaximumProcessors. ProcessorFeatureBits is u32 at 08.

## 4. Dispatch and calls in both directions

### What ntdll supplies

No callback table is passed to `ProcessInit`, `ThreadInit` or `BeginSimulation`. Wine patches module slots and provides normal ntdll exports. These are useful imports, with no mandatory HEX import list imposed by the resolver. See [`dlls/ntdll/ntdll.spec`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/ntdll.spec), [`include/winternl.h`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winternl.h#L4820), [`include/winnt.h`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winnt.h#L3104) and [EC:679–695](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L679-L695).

```c
BOOLEAN WINAPI RtlIsEcCode(ULONG_PTR pc);
void    WINAPI ProcessPendingCrossProcessEmulatorWork(void);
void    WINAPI RtlCaptureContext(CONTEXT *ctx);
void    WINAPI RtlRaiseException(EXCEPTION_RECORD *rec);
NTSTATUS WINAPI NtContinue(CONTEXT *ctx, BOOLEAN alertable);
NTSTATUS WINAPI NtContinueEx(CONTEXT *ctx, KCONTINUE_ARGUMENT *args);
NTSTATUS WINAPI NtRaiseException(EXCEPTION_RECORD *rec, CONTEXT *ctx, BOOL first_chance);
NTSTATUS WINAPI NtGetContextThread(HANDLE thread, CONTEXT *ctx);
NTSTATUS WINAPI NtSetContextThread(HANDLE thread, const CONTEXT *ctx);
ULONG64 WINAPI RtlGetEnabledExtendedFeatures(ULONG64 mask);
void *  WINAPI RtlFindExportedRoutineByName(HMODULE module, const char *name);
```

`RtlCaptureContext` captures the current caller, including entry-thunk unwind handling. `RtlRaiseException` captures a caller context and sets ExceptionAddress from it. Use an explicit repaired context for guest faults. `NtContinue`/`Ex` transfer control on success, and may return an error. `NtRaiseException` accepts an explicit context and chance. Get/Set operate through the converted native context and return NTSTATUS. Extended features returns the enabled subset of the mask. [EC:734–756](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L734-L756), [EC:836–872](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L836-L872), [EC:1464–1515](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L1464-L1515), [EC:2091–2127](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L2091-L2127).

The exported `KiUserEmulationDispatcher` and `KiUserExceptionDispatcher` are stack-based native entry points for Wine. Their spec-file argument counts are insufficient to call them as C functions. The former consumes an ARM64 context at SP. The latter’s C spelling is `void KiUserExceptionDispatcher(EXCEPTION_RECORD *, CONTEXT *)` but its naked implementation derives both inputs from SP. See sections 5–6.

[EC:949–987](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L949-L987) supplies these additional pointer-slot targets. Extra info is unused.

```c
NTSTATUS WINAPI LdrpGetX64Information(ULONG type, void *output, void *extra_info);
NTSTATUS WINAPI LdrpSetX64Information(ULONG type, ULONG_PTR input, void *extra_info);
```

`__os_arm64x_get_x64_information` writes a UINT for type 0 (live MXCSR conversion) or type 2 (fixed x87 control word `0x27f`). `__os_arm64x_set_x64_information` takes type 0 by value and updates FPCR/FPSR. Supported requests return zero, others `STATUS_INVALID_PARAMETER`. Helpers 3–8 are copied from ntdll slots with no further emulator name lookups here.

### EC caller → guest

[EC:1937–2041](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L1937-L2041) implements the checker. [Microsoft’s assembly guide](https://learn.microsoft.com/en-us/windows/arm/arm64ec-abi#exit-thunks) describes signature-specific compiler glue. The following uses Wine’s actual register choices.

1. EC code sets x11 to the potential callee and x10 to its signature-specific exit thunk, calls the checker, then immediately `blr x11` or tail-branches `br x11`. Wine initially uses a direct checker copying x9 to x11 and an indirect no-op. After initialisation `__os_arm64x_check_call`, `_check_icall` and `_check_icall_cfg` all point at the same routine. There is no independent CFG validation in that routine. Preserve x0–8, x15, q0–7 and normal nonvolatiles.
2. For valid in-range PC, let `p = pc >> 12`. EC code is `(EcCodeBitMap[p >> 6] >> (p & 63)) & 1`. [Unix virtual.c:2673–2696](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/virtual.c#L2673-L2696) marks CodeMap pairs `(StartOffset,Length)` with `(StartOffset & 3)==1` at `base+(StartOffset & ~3)`. [`RtlIsEcCode`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L1446-L1451) reads the bit. It is a page classification, not a guarantee of readable bytes or a valid call target.
3. An EC target passes unchanged. For 16-byte-aligned x64 targets Wine recognises a fast-forward prefix `48 8b c4 48 89 58 20 55 5d e9` and resolves `target+14+sign_extend_i32(*(target+10))`. It also recognises the syscall sequence at EC:2029–2039, extracts bits 32…43 of the first qword and selects a bounded syscall table entry. Import jumps `ff 25 disp32` can be followed through `*(target+6+signed_disp32)` with the check restarted. Ordinary guest targets yield `x9=target, x11=x10`.
4. The exit thunk saves native FP/LR as needed, prepares 32 bytes of x64 home space and stack arguments while keeping SP 16-byte aligned, remaps arguments and calls `ExitToX64` via `blr x16`. Treat its incoming LR as the guest return PC. For pre-call SP `S`, the guest observes `RSP=S-8`, `[RSP]=LR`, `RIP=x9`, home space at `RSP+8` and argument 5 at `RSP+0x28`. Preserve all live inputs before invoking Rust. The enclosing EC caller’s LR was already saved by the exit thunk.
5. When guest RET pops that continuation, resume **directly** at the EC instruction after `blr x16` with SP restored to S. The preceding 32-bit instruction is `0xd63f0200`. This continuation is distinct from an EC function entry. Microsoft also describes branches other than RET targeting that continuation. Honour the actual guest instruction’s stack effects. Return RAX as x8 and XMM0 as v0. The exit thunk converts the result as required, restores its frame and returns to the EC caller. See [Microsoft’s exit-thunk return hint](https://learn.microsoft.com/en-us/cpp/build/arm64ec-windows-abi-conventions?view=msvc-170#exit-thunk-arm64ec-to-x64-function-call).

For generated native code that Wine must classify as EC, [Unix virtual.c:5064–5118](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/virtual.c#L5064-L5118) recognises the [`MEM_EXTENDED_PARAMETER_EC_CODE` attribute bit](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/winnt.h#L836) (`0x40`) and sets the corresponding bitmap range on successful allocation. Ordinary executable protection alone does not perform that operation. Keep guest code and native code on separate pages. A marked JIT PC still needs translation to the corresponding guest RIP on a guest fault.

### Guest caller → EC → guest

1. Execute guest CALL normally, pushing the next RIP. Follow the IAT target, including any x64 fast-forward code or detour. Wine’s [import resolution](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/loader.c#L1024-L1056) and [winebuild export generation](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/tools/winebuild/spec32.c#L427-L453) allow an x64 stub before the real EC body. A tail jump from that stub does not push a second return address.
2. On reaching a callable EC body at `F`, distinguish the direct-return hint above. For a normal entry, read the little-endian word preceding F. Compute `entry = F + sign_extend_32(load_u32(F-4) & 0xfffffffc)`. Use a checked guest read and validate the destination. Never invoke the EC body directly with guest arguments. The entry thunk handles its signature.
3. Per [Microsoft’s worked entry thunk](https://learn.microsoft.com/en-us/windows/arm/arm64ec-abi#entry-thunks), pop the x64 return PC into LR, put **post-pop, pre-alignment** RSP into x4, set `sp=x4 & ~15` and `x9=F`. Transfer without overwriting LR. Supply mapped guest registers including x0–3 and q0–15. x4 now points at the home area, so argument 5 is at `[x4+0x20]`. Preserve the original stack value for misaligned callers.
4. The entry thunk saves XMM6–15, marshals the signature, calls `blr x9`, converts results (e.g. x0 to x8), restores registers and LR, then `br` through `__os_arm64x_dispatch_ret`. `RetToEntryThunk` consumes LR as the next guest RIP. For an ABI-aligned call, RSP is already the post-pop value. **Do not pop again.** Restore guest execution state, including the converted return value.
5. An adjustor entry thunk can tail-branch through the jump helper instead. Carry the already prepared LR, argument registers and stack state forward. For an EC destination use its appropriate entry thunk. For an x64 destination re-establish the guest return slot exactly once. This last step is a HEX implementation inference from [Microsoft’s adjustor example](https://learn.microsoft.com/en-us/windows/arm/arm64ec-abi#adjustor-thunks), subject to verification of the emitted slot and code.

**Documentation discrepancy.** Microsoft’s [overview](https://learn.microsoft.com/en-us/cpp/build/arm64ec-windows-abi-conventions?view=msvc-170) describes a pop by dispatch_ret. The detailed assembly explicitly has the emulator pop before entry and the thunk restore LR before a tail branch. The procedure above follows that worked example. Wine installs the address and does not implement the emulator side. Verify the generated thunk before supporting a different sequence. The public sources do not specify HEX’s private stack-switch frame, nested-call bookkeeping or JIT register spills.

## 5. Startup, a minimal hello.exe and context resumption

Assume a plain x64 PE entry without guest TLS callbacks, a valid stdout handle, unmodified ARM64EC Wine system exports and no debugger. Guest DLL initialisers or TLS callbacks can invoke the translator earlier in a real application.

1. [`dlls/ntdll/unix/loader.c:1843–1862`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/loader.c#L1843-L1862) prepares the first thread stack and loads ntdll. [Unix loader.c:1652–1669](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/loader.c#L1652-L1669) redirects native dispatcher, loader and start addresses. [`dlls/ntdll/unix/server.c:1856`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/server.c#L1856) supplies the image transfer address, PEB and TEB. [`dlls/ntdll/unix/signal_arm64.c`, hereafter **A64**, lines 1740–1801](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L1740-L1801) seeds x0=entry, x1=PEB, x18=TEB, SP=Tib.StackBase, PC=RtlUserThreadStart, then starts at LdrInitializeThunk with the saved context.
2. [EC:2176–2193](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L2176-L2193) installs early helpers, converts the context, invokes `loader_init` with the entry field by reference and ultimately calls `NtContinue(ctx,TRUE)`. Loader setup binds HEX, loads kernel32, resolves imports into the IAT and runs attach processing. The saved PC is normally **native** RtlUserThreadStart.
3. [EC:2151–2170](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L2151-L2170) checks and calls `BaseThreadInitThunk(0,entry,PEB)`. [`dlls/kernel32/thread.c:67–70`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/kernel32/thread.c#L67-L70) calls `entry(arg)`. For a plain guest entry the checker chooses the exit thunk. `ExitToX64` starts the guest with RCX=PEB and the synthetic return slot described above. HEX may share its internal execution loop with `BeginSimulation`. Wine does **not** require a `BeginSimulation` call at this point.
4. This example shows guest-side instructions with symbolic IAT operands. Assume a writable DWORD `written` and `msg` containing seven bytes `hello\r\n`. Subtracting `0x38` makes RSP 16-byte aligned before each CALL and leaves home space plus a fifth argument.

```asm
sub  rsp, 0x38
mov  ecx, -11
call qword ptr [rip + __imp_GetStdHandle]
mov  rcx, rax
lea  rdx, [rip + msg]
mov  r8d, 7
lea  r9, [rip + written]
mov  qword ptr [rsp + 0x20], 0
call qword ptr [rip + __imp_WriteFile]
xor  ecx, ecx
call qword ptr [rip + __imp_ExitProcess]
```

5. [`dlls/kernel32/kernel32.spec:838`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/kernel32/kernel32.spec#L838) and [line 1678](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/kernel32/kernel32.spec#L1678) mark GetStdHandle and WriteFile as imports, so allow onward resolution. For a direct kernel32 body, [GetCurrentProcessId](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/kernel32/thread.c#L143-L146) is another simple returning probe. In each returning call the guest return PC is the following instruction. The EC entry thunk moves the handle or BOOL into x8, then `RetToEntryThunk` resumes guest execution. The WriteFile thunk finds the null OVERLAPPED pointer at `x4+0x20`. Check `written == 7` separately, as this minimal example exits zero even if output failed.
6. [`dlls/kernel32/process.c:192–195`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/kernel32/process.c#L192-L195) calls [`RtlExitUserProcess`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/loader.c#L3931-L3938). Wine calls `NtTerminateProcess(NULL,status)`, runs `LdrShutdownProcess`, then terminates with the current-process pseudo-handle. No guest return follows. Alternatively restore RSP, set EAX and RET from the entry. After the exit thunk resumes, BaseThreadInitThunk calls [`RtlExitUserThread`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/thread.c#L238-L246), which exits the process for its last thread.

### When Wine actually calls BeginSimulation

For a restored **guest** PC, [Unix virtual.c:2642–2648](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/virtual.c#L2642-L2648) classifies an in-range address with the EC bit clear as emulated. [A64:455–460](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L455-L460) sets RESTORE_FLAGS_EMULATION. The [syscall return slow path](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L1946-L1950) raises SIGUSR2. [A64:1621–1635](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L1621-L1635) and the separate [signal restore path](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L376-L402) arrange an ARM64 context at `align_down(guest_sp-0x390-16,16)`, set InSimulation=1 and redirect SP/PC to that frame and KiUserEmulationDispatcher.

[EC:1316–1328](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L1316-L1328) moves SP into x0, calls `dispatch_emulation`, builds the extended AMD64 context at **CPU-area ContextAmd64** and invokes `BeginSimulation()` with zero parameters. Read guest RIP/RSP and register state from that buffer. No guest call occurred, so do not push a synthetic return. Transfer control or terminate. Returning from this path reaches `brk #1`.

## 6. Translated faults, recovery and suspension

### Fault → guest exception

1. For an access fault [A64:1235–1281](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L1235-L1281) starts ExceptionAddress at the host PC. For ordinary memory faults it records operation (0 read, 1 write, 8 execute) and fault address in ExceptionInformation[0..1]. A handled VM fault can retry directly. Syscall faults have separate handling. Alignment faults can take the misalignment path. For an unresolved user fault Wine captures the native ARM64 context.
2. [A64:865–894](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L865-L894) skips the initial debug event when InSimulation is set. Otherwise a debugger can handle it before dispatch. Wine backs up the saved PC by four for EXCEPTION_BREAKPOINT. It builds the [`0x460` native frame](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L149-L158) below aligned interrupted SP, restores x18 to TEB and enters KiUserExceptionDispatcher. At frame base B are ARM64_NT_CONTEXT +000, CONTEXT_EX +390, EXCEPTION_RECORD +3b0, alignment word +448 and red zone +450. See also [virtual_setup_exception](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/virtual.c#L4625-L4669).
3. [EC:1350–1387](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L1350-L1387) subtracts `0x670` from SP. With `D=B-0x670`, ordinary dispatch calls `init_xcontext(D,B)` and, if resolved, `ResetToConsistentState((EXCEPTION_RECORD *)(D+0xa20), (CONTEXT *)D, (ARM64_NT_CONTEXT *)(D+0x670))`. The second argument is the **stack-local** AMD64 view of interrupted ARM registers. It can contain JIT host PC/SP. It is distinct from the persistent `ContextAmd64`. The third is the native fault snapshot. Wine does not check InSimulation before invoking reset.
4. **HEX obligation.** Recognise a genuine translated guest instruction using thread state and a host-PC-to-guest-instruction mapping. Leave unrelated native faults intact. Recover the precise architectural state at the guest fault boundary from spill metadata, live host registers and committed guest state. Repair the **second argument in place**, including guest RIP/RSP, GPRs, flags, x87, SIMD and valid extensions. Set ExceptionAddress to the correct guest instruction address and translate the fault details when necessary. Preserve guest fault-versus-trap semantics. Do not blindly advance RIP, substitute a stale block-entry snapshot, or overwrite the local CONTEXT_EX offsets. Make simulation state consistent for native handlers. For normal continuation return void to Wine. Wine does not rebuild the guest view from the third argument after this call. The precise spill and rollback algorithm belongs to HEX.
5. If `pWow64PrepareForException` is set or the original 16 thunk bytes changed, Wine first invokes the x64 exception thunk with x9 set to its address via `ExitToX64`, bypassing ordinary exit-thunk frame construction. See [`dlls/ntdll/signal_x86_64.c:144–159`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_x86_64.c#L144-L159). Otherwise it proceeds directly to [`dispatch_exception` in dlls/ntdll/exception.c:258–323](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/exception.c#L258-L323), with the same record and repaired AMD64 context.
6. Vectored handlers run before SEH. A request to continue invokes `NtContinue(ctx,FALSE)`. [`dlls/ntdll/unwind.c:2078–2089`](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unwind.c#L2078-L2089) handles EC frames through native conversion. Unhandled exceptions reach `NtRaiseException(rec,ctx,FALSE)`. [Unix thread.c:1704–1724](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/thread.c#L1704-L1724) gives the debugger a chance, then terminates if unhandled. A guest continuation returns through the emulation dispatcher in section 5. A native continuation resumes directly.

**Special case for [`STATUS_EMULATION_SYSCALL` (`0x40000039`)](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/include/ntstatus.h#L217).** [EC:1334–1354](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_arm64ec.c#L1334-L1354) handles this *before* ordinary reset. For a valid X8/RAX syscall index it copies X4/R10 into X0/RCX, saves the incoming PC in X4 and selects the x64 [`invoke_arm64ec_syscall` shim](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/signal_x86_64.c#L128-L142). The shim calls the indexed entry through the guest side, preserving the thunk return path. An invalid index gives X8=STATUS_INVALID_SYSTEM_SERVICE. Both paths set InSimulation and call dispatch_emulation. The supplied PC must be the continuation in the syscall thunk. This describes Wine’s consumer of the status, without prescribing how a translator generates it.

### Simulation flag and cooperative suspension

* Wine sets InSimulation on redirected guest entry. The inspected dispatcher does not wrap a complete translator loop or clear the flag on native transfer. HEX should publish it while executing translated state, clear it for stable native execution and handle re-entry by nesting private state. Never use InSyscallCallback as an emulator nesting counter.
* [A64:1572–1582](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L1572-L1582) requests cooperative suspension if SuspendDoorbell is non-null and either flag is set. When the server reports suspension Wine writes `0xffffffff` through the pointer and sets suspend_pending. The stack allocator does not install doorbell storage. For cooperative operation provide a stable, initially zero, per-thread u32 and poll it at safe points, including long-running loops.
* To honour a pending request, materialise an accurate context, leave simulation and call `NtContinue` when both flags are clear. [Unix server.c:839–866](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/server.c#L839-L866) and [A64:408–431](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/unix/signal_arm64.c#L408-L431) show Wine clearing the doorbell and pending flag, waiting for suspension and restoring the possibly modified context. Wine’s syscall callback exit also clears its guard and checks the doorbell outside simulation. Do not acknowledge it by merely zeroing the word.

## 7. Verification checklist

Source checks used the pinned Wine headers with Clang targeting `arm64ec-pc-windows-msvc`. Static assertions checked the principal sizes, TEB/PEB pointers, context offsets and load-config metadata pointer. The callback list was compared with the Wine declarations and resolver. These checks do not establish runtime compatibility.

1. Inspect the linked PE, CodeMap, redirected callback destinations, and all three raw EAT targets. Trace first-thread ordering and the 64 feature probes before activating guest code.
2. Run the example in section 5. Check the two returning imports, stack balance, seven output bytes, process status and NULL-handle termination notification. Separately test ordinary entry RET, nested callbacks, XMM6–15 preservation, stack arguments and an adjustor tail jump.
3. Adapt [Wine’s simulation_thread and test_xtajit64](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/tests/wow64.c#L2224-L2336) to locate `hex.dll`. The test helper [looks up specific default filenames](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/tests/wow64.c#L211-L216) and can skip a renamed emulator. It sets guest RIP/RSP, sets InSimulation, calls BeginSimulation and expects thread exit `0x1234`. A skip or normal return fails to demonstrate this path.
4. Exercise [Wine’s context-redirection and suspension cases](https://github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/ntdll/tests/wow64.c#L3384-L3575). Deliver a controlled guest access violation, verify a guest handler sees the exact fault address and guest RIP, then resume at a known instruction. Separately verify native exceptions stay native, and that a queued flush invalidates stale translations. Record results against the actual target Wine or Proton revision.
