# Adaptive x87 for RUNE v2

This is a research build based on HEX `7f425177f765a893d496b670466634d2b894b66b`.

**Revision 88** retains binary80 register values and checks the guest control word at execution time. It uses bounded hardware arithmetic when the result and observable state are compatible. It can defer intermediate state when HEX can reconstruct it on a fault. It adds [exact register comparisons and direct status transfers](#revision-81-and-status-transfers), [skips redundant exception clears](#revision-83-and-redundant-exception-clears), preserves edited x87 contexts across [NtContinueEx](#revision-84-and-extended-continuation), handles [MMX streaming stores](#revision-87-and-mmx-store-faults), and introduces [hardware-guarded speculative FP reduction loops](#revision-88-and-guarded-speculative-fp-loops) alongside guarded two-operand `MULSS`.

All [32 dedicated x87 kernels](#revision-88-on-the-pixel) matched the Ryzen 9 3900X on both result bits and status words when translated on a physical Pixel 7 Pro. Reduced HEX differed on 11 values and 22 status words. Revision 88 won 193 of 200 alternating launch pairs across the 32 kernels (including 112/112 arithmetic and 24/24 array pairs) and beat reduced HEX on 31 of 32 unpinned warm medians (0.930× to 3.118×); pinning the status suite isolated the remaining variance to CPU placement (1.435× on CPU 0, 1.034× on CPU 4, and 0.994× on CPU 6 for `statusMemory`).

In revision 88, [pinned workloads](#pinned-workloads-with-revision-88) beat reduced HEX on **every workload and every CPU core** (35 of 36 pairs): scalar N-body reversed its earlier +11.14% CPU 0 regression to run **20.18% faster on CPU 0, 35.08% faster on CPU 4 and 37.18% faster on CPU 6** (12/12 pairs), mixed x87 and SSE2 won 12/12 pairs (−19.06% to −44.26%), and scalar matrix multiplication won 11/12 pairs (−0.56% to −33.49%).

In the preceding application test, all [78 OpenTTD saves](#openttd-160-with-revision-86) matched across native ARM64, reduced HEX and revision 86. Revision 86 took 2.05% less wall time than reduced HEX at 100,000 ticks. Its median long-minus-short interval was 3.16% lower. This comparison covers one workload on one phone.

**Full compatibility remains open.** These measurements target an AMD Ryzen 9 3900X. Other CPU profiles and several [state recovery cases](#compatibility-still-open) still need qualification. Earlier revisions have separate measurements.

## What the public record establishes

I used prose documentation and commit descriptions for Essplode, processor manuals, HEX's own code and independent experiments. I did not inspect or import Essplode implementation files, test vectors or generated code.

* Essplode's [development notes](https://github.com/essplodeapp/essplode/blob/0749cd82c7baebf356d469502eba0ae471739ad2/docs/DEVELOPMENT.md#L176-L183) describe groups of x87 instructions running on ARM64 doubles with the Windows control word `0x027f`. Already-set precision status and exponent bounds avoid an expensive status read. Loads, arithmetic, swaps, stores and comparisons can share that path. Extending it across unrelated integer instructions did not help their workload. Their Heaven measurements are application-specific.
* Its [architecture description](https://github.com/essplodeapp/essplode/blob/0749cd82c7baebf356d469502eba0ae471739ad2/docs/ARCHITECTURE.md#L119-L124) describes integer extended arithmetic, separate transcendental handling and restartable memory faults. Its [test report](https://github.com/essplodeapp/essplode/blob/0749cd82c7baebf356d469502eba0ae471739ad2/docs/EMULATOR.md#L100-L115) lists remainder differences, additional status-only differences and a gap in transcendental testing against Rosetta. Its [exception change](https://github.com/essplodeapp/essplode/commit/0749cd82c7baebf356d469502eba0ae471739ad2) also highlights pending exceptions. The precise internal register representation and fault replay protocol are unverified. The deferred state design below is HEX's own.
* [AMD64 Architecture Programmer’s Manual, volume 1](https://docs.amd.com/api/khub/documents/sfvvekC9mDflu6vd3R0NXA/content#page=329) defines precision control for basic arithmetic and square root. A 53-bit significand retains the extended exponent range. An x87 load, arithmetic result and later memory conversion have different rounding requirements. [Volume 5](https://kib.kiev.ua/x86docs/AMD/AMD64/26569_APM_v5-r3.13.pdf#page=315) describes partial remainder reduction. Remainder and transcendental behaviour should be qualified by CPU model.

## Design decisions

| Question | HEX decision | What makes the shortcut safe |
| --- | --- | --- |
| Which precision applies here? | Inspect the guest control word at execution and publish a new word immediately after FLDCW succeeds. | Check pending exceptions before each waiting access that can expose one. |
| When can ARM arithmetic run? | Use exact arithmetic on bounded inputs or a matching rounding rule with the relevant exception already sticky. | Reject unsupported exponents, cancellation, precision loss and incompatible modes before committing a result. |
| What can be deferred? | Keep the proof and predicted operands on a private edge. Rebuild intermediate x87 state only if a guest access faults. | Reload mutable operands, commit the final physical payloads and invalidate the proof on other entries. |
| What happens on a miss? | Pass captured values to the general binary80 evaluation. | Preserve guest access order and avoid rereading memory. Transcendentals use the measured Ryzen model. |

### Why control word changes matter

The [precision switching test](../crates/hex-rune/tests/x87-variants.c) starts at 1.25 and adds 2⁻²⁵ a total of 100,000 times. Each iteration loads a control word, adds, then stores a double. The first iteration selects a 24-bit significand. At 1.25 the spacing is 2⁻²³, so the sum rounds back to 1.25 and sets the precision flag. The second iteration selects 53 bits and keeps the increment. On the next 24-bit iteration the exact sum lies halfway between two representable values. Rounding to the even significand selects 1.25 again. Each following pair repeats the cycle.

| Execution | Final binary64 bits | x87 status |
| --- | --- | --- |
| [Ryzen](adaptive-x87/rev77/variants/native.txt) | `3ff4000008000000` | `0020` |
| [Pixel with reduced precision](adaptive-x87/rev77/variants/samples.txt) | `3ff40c3500000000` | `0000` |
| [Pixel with adaptive precision](adaptive-x87/rev77/variants/samples.txt) | `3ff4000008000000` | `0020` |

The reduced implementation kept every increment. The adaptive path can reuse the increment while applying the current precision on every iteration. Retaining a binary64 result until the end of the loop would change the answer.

## Execution contract

RUNE v2 keeps eight explicit 64-bit significands at the existing MMX offsets and eight sign/exponent words. Full physical tags, TOP, status and control stay in the guest frame. The frame grew from 768 to 832 bytes, with corresponding Wine and OMEN changes. GRIMOIRE revision 84 invalidates translations built before the new continuation boundary. A 16-bit replay descriptor occupies the padding next to the physical tag word. The last 32 bytes hold instruction and data addresses, opcode and selectors, and a descriptor for faults inside a guarded expression. Rebuild both workers and the DLL together. The measured DLL grew from 1,620,992 to 1,799,168 bytes (174 KiB). This measures file size only. Resident memory and generated code size depend on the workload.

[The translator](../crates/hex-charm/src/v2/x87/window.rs) recognises two private stack double loads, a popping addition or multiplication, an optional duplicate, square and square root, then a popping double store. It rejects interior entries, unsupported memory ordering and conflicting fault recipes. Each execution checks current state, so a control word change does not require a cache flush. A hit needs empty tags, TOP zero and masked exceptions.

1. **Exact values with clean status.** A rotated-bit test bounds the exponent and limits each input to 21 significant bits. For ordinary pairs the allowed exponent interval is −255 to 256. Addition also requires a gap of at most 31, giving at most 53 bits including carry. Products need at most 42 bits. Exact cancellation goes to software for the correct zero sign. The square pattern uses a tighter positive interval and checks for at most 26 bits before removing the exact square and root.
2. **Precision already sticky.** With PE set, bounded positive normal inputs and matching nearest rounding, hardware can round to 53 bits or to 24 bits if both loads convert exactly to binary32. For nearest addition, a positive addend strictly below half an ulp cannot change an exactly representable first operand. HEX can return that operand directly when PE is already set. Ties stay on the rounding path. The shim protects the guest SSE status. HEX still saves and restores FPSR for these potentially inexact operations. Masking exceptions alone would lose the first PE transition. For positive PC=53 addition with a larger first exponent, HEX can also split the second operand into whole ulps and a left-aligned remainder. If the whole part leaves the exponent unchanged it rounds directly in the requested mode. The store is exact. An exponent gap of at least 54 only needs a check for rounding upwards. This route avoids touching FPSR.
3. **Extended addition.** At PC=64 with PE set and a first operand one to 63 exponents larger than the second, HEX uses integer arithmetic for either sign and all four rounding modes. It retains the discarded fraction alongside the aligned significand. For subtraction, negating both halves together gives a floor and a positive remainder. A tie can be resolved from the aligned addend because the first significand has eleven trailing zeroes. If the exponent would change or the rounded result meets the lower boundary, HEX replays the operation. Otherwise it rounds first to 64 bits, then separately to the binary64 destination. Store rounding sets C1. The square and root shortcut requires positive operands and nearest rounding.
4. **Small denormal addend.** With DE and PE already set, the second operand may be any non-zero binary64 subnormal of either sign. The first operand must have a biased exponent from 66 to 2045. The ratio of magnitudes is strictly below 2⁻⁶⁵, so even at the edge of a power of two, nearest rounding at PC=53 or 64 recovers the first operand. At PC=53, directed rounding can move to a neighbouring binary64 value according to the signs and mode. HEX normalises the popped second operand with an integer leading-zero count so its MMX alias remains correct. The first DE and PE transitions and directed PC=64 still use the general path.
5. **Guard miss.** [Integer arithmetic](../crates/hex-charm/src/v2/x87/number.rs) uses a 128-bit intermediate with a sticky low bit and explicit rounding for each destination. [The step helper](../crates/hex-charm/src/v2/x87/mod.rs) handles stack effects, flags, conversions, comparisons, packed BCD, remainder, scaling and extraction. For a masked expression, one call runs the regular instruction steps under one register save and proposes a store. Guest memory access stays in the JIT. The helper consumes captured inputs without re-reading either address. With any exception unmasked, HEX preserves each instruction boundary. The fallback's exactness claim is limited to the tested operations and conditions.

### Repeated stack additions

Some counted loops repeatedly add a small step to an accumulator. RUNE now specialises a direct backward branch through two stack loads, FADDP, an optional duplicate followed by FMULP and FSQRT, and FSTP, up to four scalar MOVSD transfers on the private frame, a register INC or DEC and JNE. The transfers may use XMM0–13. A write to the second input, a change to RSP, a join inside the sequence or a different tail prevents this specialisation. The first iteration uses the full helper. The helper can authorise reuse only with empty tags, TOP zero, no pending exception and all exceptions masked. RUNE materialises incoming integer flags once at the single entry. Floating-point operations and MOVSD preserve carry, as does the INC or DEC at the end. The counter can therefore replace the lazy flag descriptor without another carry check. Outside the loop, consecutive pending INC and DEC operations also avoid the carry helper when the full descriptor excludes overrides.

The back edge alone can carry the previous inputs, comparison mask and change in stored bits in scratch registers Q14 and Q15. Every iteration still reads both input addresses and stores to the output address. A mismatch takes the captured operands to the helper. A repeated pair can reuse the entire result including the status flags and physical payloads. A new first input can reuse the increment under these conditions.

* PC is 53 or 64. The old and new first inputs and their stored results have the same sign and normal exponent. The extended register must also have that exponent. Both stored results must be strictly between consecutive powers of two. A different exponent or a boundary result requires fresh evaluation.
* In those units, changing the first input by k binary64 steps shifts the exact sum by k steps. At PC=53 the register shifts by k significand units. At PC=64 it shifts by 2048k. Rounding towards zero or either infinity preserves the translation. At a nearest-even tie, k must be even. HEX detects a PC=53 tie from the addend's lowest set bit and a PC=64 store tie from the eleven discarded bits of the register result.
* The store updates memory even when the rounded value stays the same. The physical MM7 payload changes by 2048k, preserving bits that a binary64 store discards. For a plain addition MM6 stays fixed. The sticky flags, C1 and the final operation metadata are unchanged. The existing replay path reconstructs the pre-store register value if the write faults.
* For the square and root sequence, both inputs must be positive and rounding must be nearest-even. For a positive p-bit sum r in [1, 2), scaling by a power of two preserves the argument because even squared binary64 values fit the extended exponent range. If r is one, both operations are exact. Otherwise, rounding the square introduces at most half an ulp of the square. That error is strictly smaller than the distance to either squared rounding midpoint around r. The rounded root therefore returns r. The duplicate leaves the same significand in the popped MM6 slot as in MM7, so HEX updates both.
* A changed sum can still make an exact square inexact. Until PE is sticky HEX requires at most 26 significant bits in the original sum and keeps the low 27 bits of the binary64 input fixed. The increment then preserves that bound and the new square needs at most 52 bits. Any guard failure re-evaluates the captured input pair.

The [Z3 check](../scripts/prove-x87-add.py) models the exact sum as a real number and the change as an integer. It found [no counterexample](adaptive-x87/add-proof.csv) for either precision under nearest, floor or ceiling in magnitude. Removing the parity guard admits a midpoint counterexample at each precision. Removing the register exponent guard admits a counterexample when a directed store saturates at the largest finite double. Z3 also excluded crossing a root midpoint under the stated square error bounds and checked the 26-bit grid condition. These checks cover local arithmetic lemmas. They do not verify instruction decoding, register allocation or fault handling.

A [code generation test](../crates/hex-charm/src/v2/x87/tests.rs) checks the actual backward branch and rejects unsafe tails. [OMEN](../crates/hex-omen/src/suite.rs) adds 4,262 native comparisons of five-iteration loops. They cover changes in the accumulator, a written addend, live stack entries, signed steps, underflow, overflow, tie parity and exponent crossings. The test initialises all eight physical registers and compares the entire FNSAVE image, including the popped MMX aliases. ADD before the loop and ADC afterwards exercise carry preservation. Another 24 integer cases mix unary operations at different widths with BT or ROL overrides. A case whose shape forbids reuse tests the ordinary path. These loops do not force page protection to change mid-iteration.

The native test `repeat_add_translation` generates 98,304 trials across the three precisions and four rounding modes. The guards admitted 64,469 comparisons, including 13,594 identical inputs, 46,544 freely translated inputs and 4,331 parity-constrained translations. The test checks the proposed store and status against the Ryzen and reconstructs the state before a faulting store against a native FXSAVE snapshot. It does not count rejected candidates as comparisons. The corresponding square and root test admitted 15,821 of another 98,304 inputs. These comprised 3,288 identical pairs, 6,284 free translations, 3,486 constrained by parity and 2,763 on the exact square grid. It also checks the discarded duplicate in the native register image.

This test caught a directed overflow bug with CW `0x067f`. Adding `7fefcc83ffe48348` and `7fc343b5d5ded6fe` produced an extended exponent of `43ff`, but the store saturated to `7fefffffffffffff`. Replacing the first input with `7fe589d45667323a` then predicted `7fe5bd505682aef1` instead of the native `7fea5ac1cbdee7f9`. The status words agreed. Revision 29 checks the extended exponent before allowing a changed input. Eight additional two-iteration OMEN cases cover both signs, saturating rounding directions and both affected precisions. All eight failed on the preceding worker and passed on the corrected one.

### Memory arithmetic and changing precision

Revision 41 recognises [one-load expressions](../crates/hex-charm/src/v2/x87/window/memory.rs) with FADD, FSUB, FMUL, FDIV or FSQRT followed by FSTP. Only one physical stack slot changes. HEX requires empty tags with TOP zero, masked exceptions, PC=53, nearest rounding for both units and no status bits except optional PE. With PE clear the sum or product must be provably exact. With PE sticky the translator permits wider inputs within the exponent bounds and saves and restores FPSR. A positive normal power of four has an exact root, so its unbiased exponent can simply be halved. The helper handles other roots and divisions until PE is sticky. A zero sum or difference also returns to software. The first load and any second load each have their own guest address and fault boundary.

A live ST(0) followed by repeated memory FADD requires different reasoning. For same-sign normal inputs at PC=64 with masked exceptions, a single full evaluation measures the rounded increment in units of the current binary80 significand. The incoming and outgoing exponent must agree. The next iteration reloads the addend, verifies its bits, adds the increment and checks the explicit integer bit before committing. A carry returns to the helper. At an exact nearest-even midpoint the increment must be even so that the next starting parity is unchanged. Directed modes need no parity check. The instruction and data addresses stay constant on this private edge. A fresh entry always checks for pending exceptions.

For repeated FMULP, the first full evaluation can establish PC=53, nearest rounding, masked exceptions, sticky PE, an empty stack and a bounded positive multiplier. HEX reloads both inputs and rechecks the multiplier and accumulator range. UMULH returns the upper 64 bits of two left-aligned significands. When the product leads at bit 62, adding 512 and discarding ten bits rounds it except at possible ties. If the ten bits are zero after the addition, the discarded word could affect the decision. That case and products leading at bit 63 take protected hardware multiplication. MM6 already holds the multiplier. The store updates MM7 and leaves PE set.

Revision 43 prepares the aligned multiplier and its exponent adjustment once per successful helper evaluation. In the private loop, the translator uses the previous product as a prediction while both guest reads complete. It checks the loaded first operand against the prediction and the loaded second operand against the saved multiplier. The previous product is disposable scratch data. A wrong prediction can still use protected FMUL with the actual inputs if the multiplier and range checks pass. Otherwise the helper receives both captured operands. Only the predicted calculation uses the cached exponent adjustment. The explicit leading bit of the rounded significand supplies the final exponent increment.

FLDCW checks for a pending exception before its load and recomputes the summary and busy bits from the new masks and old sticky flags. Integer flags remain recoverable across that change, freeing the fault record for the next x87 expression. The new sticky addition path accepts positive operands of at most 26 significant bits with an exponent gap of at most 26 and biased exponents from 960 to 1087. The exact sum needs at most 53 bits including carry. At PC=24 with nearest rounding, adding half a unit minus one plus the retained low bit and clearing 29 low bits rounds once, including at ties. There is no intermediate binary32 rounding of either load.

A stack-relative FLDCW followed immediately by a balanced addition can test the incoming control word together with SW and TW. The first waiting check precedes the control-word load. With sticky PE alone and an empty stack, the fast case admits 0x007f or 0x027f and writes CW before the first data load. A missed control check recomputes the exception summary and checks it again before touching data. A rotated fraction test restricts both operands to biased exponents 998 through 1024 and at most 26 significant bits. Wider inputs can still use the general sticky path without repeating the loads. A separate short path for standalone additions with clear status accepts positive inputs with at most 21 bits and exponents 1000 through 1031. After the store succeeds, both paths write the physical significands and pack the exponents into one 32-bit write.

### Reusing a sum across a loop

Revision 45 extends the guarded addition path across a small set of integer instructions, conditional branches and XMM moves. The [loop analysis](../crates/hex-charm/src/v2/x87/window/grid.rs) rejects side entries, stack pointer writes, conflicting uses of Q14 or Q15, and further x87 operations. A fresh entry clears D14. The loop’s own branches can skip that clear. An ordinary fallback invalidates the saved proof. Each successful evaluation still updates the popped payloads, and each iteration reads the guest operands again. A failed check after the second load hands both captured values to the ordinary evaluation path.

* **Changing addend.** The preceding result in D14 predicts the next first input. HEX compares all 64 bits and checks the exponent and fraction bounds on both operands before FADD. This keeps the calculation exact even if another value has replaced the second operand at the same guest address. The last instruction, data pointer and empty-stack status are unchanged on a hit. Both popped registers can change, so HEX writes their significands and exponents after a successful FSTP.
* **Changing precision.** The initial calculation establishes sticky PE and an exact positive binary64 sum in the same exponent interval as its first input. Subtracting the initial input encoding from that sum gives the addend in units of the interval’s spacing. Each subsequent FLDCW checks the new word and commits it before the first FLD. HEX requires both the previous rounded result and the unchanged addend to match the loaded bits. It adds the saved increment, applies the current precision and checks for an exponent carry. Because both operands are positive, an exact sum that crosses the upper boundary cannot round back below it. On a hit only the MM7 significand needs updating. The addend in MM6 and both exponents are unchanged.

The [arithmetic checks](adaptive-x87/add-proof.csv) include the control word predicate and one induction step for PC=24 and PC=53. Allowing a carry admits a counterexample at each precision because the spacing doubles. The emitted code has separate tests for loop entry and fault recovery. A further 2,048 native OMEN cases vary destination, addend, precision, rounding and exponent boundaries. The surrounding byte and word TEST instructions can use a single ARM ANDS when the mask excludes the sign bit. The unshifted result also supplies the deferred parity calculation.

I also tested leaving the two empty slots as binary64 values across instructions. That required extra checks at state images, helper calls, faults and dispatcher exits. Two paired Pixel trials gave no consistent timing advantage. The retained paths defer reconstruction of intermediate state until a fault and commit the final aliases on success.

The new OMEN loops exposed seven status mismatches. A quiet NaN in ST(0) suppresses the denormal operand flag when the memory operand is subnormal. The conversion step had set DE before NaN handling. The fix removes that instruction’s tentative DE while preserving older sticky flags. A separate set of 32 cases covers all eight memory arithmetic and comparison encodings with NaN, infinity, zero and one. Another 2,048 seeded loops exercise product and precision-change boundaries, including disjoint destinations that defeat product prediction. A further 256 standalone sums check both sides of the short exponent and fraction tests.

The [Z3 checks](adaptive-x87/add-proof.csv) also cover translation of the live increment with a wrapping addition, high-half product rounding outside the possible midpoint interval and the 24-bit rounding rule. The product check allows any discarded lower word. Removing the midpoint guards admits counterexamples. Additional bit-vector checks cover the wrapped exponent adjustment, both rotated operand tests and packing the two biased exponents. They check arithmetic identities. OMEN and the Win64 probes exercise the emitted instructions.

### Faults and state visibility

Some paths keep a shadow in the guest frame. On the repeated path and the exact hardware addition path, the [fault map](../crates/hex-charm/src/v2/x87/window.rs) instead records a compact replay recipe at the second load and final store. These entries use the existing no-integer-repair encoding with a reserved register pair. The [Wine handler](../crates/hex-rune/src/wine.rs) checks both the recipe and the faulting ARM instruction before capturing X6 or X6 and X7 from the interrupted context. This avoids writing out recovery data on every successful iteration. The first load can be positive zero. A separate descriptor distinguishes it from the absence of deferred work. The guest RIP map, preceding opcode, instruction length and stack displacement reconstruct the instruction and data pointers. Failed stores expose the pre-pop state. Successful stores commit status and pop. Empty slots retain their MMX payloads.

A generated-code test reads 48 recipe sites across addition, multiplication, square and root loops, a standalone sum, a control change followed by a sum and the two new loop paths. It checks the mapped instructions, rejects altered register encodings and compares the recovered stack, flags and tags with a stepwise evaluation. This complements the actual Wine faults below.

**Delayed exceptions.** Following the [Intel SDM, volume 1, chapter 8](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=237) and [AMD64 manual](https://docs.amd.com/api/khub/documents/sfvvekC9mDflu6vd3R0NXA/content#page=369), a waiting instruction checks ES before reading its guest operand. When ES is set, a mapped ARM trap transfers control to [Wine fault handling](../crates/hex-rune/src/wine.rs). The handler selects the highest priority unmasked condition. A non-waiting status read can still observe the pending state. An inexact result can commit before the trap, a floating-point register range exception can wrap its exponent by 24,576 and an unmasked range error on a narrowing store can suppress both the write and the pop.

**State images.** [FRSTOR, FLDENV and FXRSTOR](../crates/hex-charm/src/v2/x87/image.rs) read into temporary storage before changing guest registers. FXSAVE and FXRSTOR support both REX.W encodings. They transfer the x87 header, physical abridged tags, logical ten-byte payloads, MXCSR and sixteen XMM registers. HEX leaves bytes 416–511 untouched on save. Misalignment and [invalid MXCSR high bits](https://www.felixcloutier.com/x86/fxrstor) cause a mapped general protection fault. The guest mask is 0xffff. OMEN excludes the two upper mask bytes where this Ryzen advertises an extra capability. The 80 comparisons exercise every TOP, five tag patterns and both encodings, then execute ADDSD with the restored rounding mode. A further twelve cases cover addresses and selectors with ES both set and clear, including both values of address bit 47.

**Last operation.** The [decoder](../crates/hex-charm/src/trace.rs) saves the original escape and ModR/M bits before lowering. Leaf or wrapper candidates that would discard those bytes remain separate calls. Register-only operations retain the previous data address. Ordinary memory operations record the effective address once the access succeeds, or when an unmasked exception suppresses the store. A fused expression commits the final instruction and destination once. If a later operand faults, HEX recovers the previous instruction from the mapped RIP, instruction length and opcode, and the last load address from the live stack pointer and displacement. This avoids reading either guest address during recovery.

On this Ryzen, FNSTENV exposes the retained fields even with no pending exception. FXSAVE only exposes them with ES set. The implementation follows this observed profile. Legacy 14-byte environments have 16-bit pointers and no opcode. Legacy 28-byte environments have 32-bit pointers. The wide FX encoding has 64-bit fields. On restore the [measured profile](#revision-63-and-restored-x87-addresses) sign-extends the low 48 bits. The narrow encoding transfers selectors and low addresses. The tests use the observed long-mode CS 0x33, SS 0x2b and DS 0. Other selector conventions remain unqualified.

[Wine context repair](../crates/hex-rune/src/context.rs) converts physical slots into logical ST order and physical abridged tags. On this Hangover build the exception handler receives the correct x87 state. NtContinue can then provide an empty x87 area with a zero control word to BeginSimulation. The original workaround kept the faulted state, losing changes to the handler’s context.

### Handler edits and nested faults

For example, a Win64 vectored exception handler changed CW from `037f` to `027f` and ST(0) from 1 to 1.625. Revision 47 resumed with the original values. In a second test the handler masked a pending divide by zero, cleared ES and retried the same FWAIT. Revision 47 raised the same exception again. The previous build under QEMU disagreed on all 96 initial access violations and exited on the third delivery at FWAIT.

Revision 48 uses the fault marker in each emulator frame to remember the address of the CONTEXT that HEX repaired. The [callback return path](../crates/hex-rune/src/dispatch.rs) checks the current frame, the exact distance to its immediate parent and the live portion of the intervening stack. It copies the header and register slots through the checked memory reader while the handler's context is still live. The address comes from ResetToConsistentState. The callback cannot select an unrelated context by passing a pointer in a guest register. A nested handler updates its own parent. A missing or invalid image leaves the original recovery path intact.

After accepting a handler image HEX clears the captured operands and replay descriptor. Otherwise a deferred load could replace the edited value a second time. A complete image supplied by NtContinue still takes precedence. The original handler pointer is never read after returning to native execution. The first [guarded read fault](../crates/hex-rune/tests/x87-fault.S) verifies the replacement 1.625 on resumption after the second operand faults.

The original [differential test](../crates/hex-rune/tests/x87-edit.c) edits a Linux signal frame on the Ryzen and a vectored exception context in Win64. It covers every TOP, all three precision choices and all four rounding modes. Each of 96 combinations contributes a read fault, a retried FWAIT and an outer and inner fault with distinct payloads. The outer handler changes one more byte after the inner return. The test records CW, SW, physical tags and all eight logical ten-byte registers, including empty slots. All 384 [records](adaptive-x87/edit-hashes.txt) matched on the [Pixel](adaptive-x87/edit-loaders.txt) and in the [fresh Wine replay](adaptive-x87/wine-replay.txt). Those 384 records cover synchronous returns through the guest callback boundary.

### Restoring a copied context

The first context recovery update kept code generation revision 53. Those changes affected the dispatcher and context handling. The [earlier release](adaptive-x87/rev53/hashes.txt) passed the original 384 cases. In the [expanded test](../crates/hex-rune/tests/x87-edit.c), it lost the x87 header on all 96 direct calls to `RtlRestoreContext` and all 96 calls using a copy. During nested restores, Wine then stopped with a nested exception on the signal stack.

Three changes address these failures.

1. On a normal return the [context decoder](../crates/hex-rune/src/context.rs) checks the floating-point component flag. A handler can clear bit 6 of the control word or provide an entirely zero x87 image. HEX fixes the reserved bits as FXRSTOR does and derives ES and B from the restored flags and masks. Ignoring these edits could make a retried FWAIT raise the same exception again.
2. A non-local return skips the normal handler exit. For a direct ARM64EC export call to `RtlRestoreContext(ctx, NULL)`, the [dispatcher](../crates/hex-rune/src/dispatch.rs) takes a checked copy before transferring control. In that revision the next entry on the thread consumed the snapshot. [Revision 56](#revision-56-and-queued-callbacks) handles intervening callbacks. Only a matching instruction pointer and stack pointer with an absent x87 header can use it. This works when the handler passes a different buffer and then abandons its stack. An explicit non-empty resume header takes precedence.
3. On a fault, [RUNE](../crates/hex-rune/src/wine.rs) now saves the live guest stack pointer from the pinned register in the interrupted frame. Without that update, the unwinder could retain an extra frame after each nested copy. This both hid the outer edits and eventually exhausted the emulator stack.

The [Ryzen comparison](adaptive-x87/rev53-context/edits.csv) covers 1,152 direct, nested, copied, reserved-bit and zero-image records. It also inverts ES and B for all 4,096 combinations of exception masks and flags on each of two return paths. An [independent checker](../scripts/summarise-x87-edits.py) reconstructs the expected header and all 80 register bytes before comparing the native and translated streams. The Linux signal frame supplies the hardware reference for the x87 image. Win64 handler dispatch is tested separately through Wine.

The [same 9,344 records](adaptive-x87/rev53-context/edits.txt) matched on the Pixel and under QEMU. The latter also passed with profiling enabled and with `HEX_V2_INLINE_IBC=0`. Disabling the inline branch cache had prevented guest entry because [v2 assembly](../crates/hex-charm/src/v2/entry.S) uses the adjacent thread header even when no branch targets are cached. The dispatcher keeps that storage and leaves the slots empty in this mode.

### Direct NtContinue and rejected requests

Revision 54 extends the same recovery to Win64 callers of `NtContinue`. The [previous release](adaptive-x87/rev54/edits.txt) passed the 9,344 original cases, then stopped at an unsupported instruction on the first direct request. Wine exposes both a Win64 entry point and an ARM64EC destination. The [resolver](../crates/hex-rune/src/continuation.rs) uses HEX's own auxiliary imports and the loaded ntdll image's relocation and redirection metadata to recognise those two addresses for each continuation. It checks the size and address range of each table, requires an exact source match and validates that the destination is EC code. This uses the normal Wine entry thunk. It does not implement a general interrupt handler or infer a system call number.

The [dispatcher](../crates/hex-rune/src/dispatch.rs) keeps these entry points out of translated traces and inline EC stubs. Through revision 55 the request snapshot survived only to the very next entry on that thread. A rejected continuation returns to the caller and discards the snapshot. This matters when the caller later resumes at the same instruction and stack pointer with a different x87 value.

The [extended test](../crates/hex-rune/tests/x87-edit.c) adds 4,768 records. It exercises both values of the alert argument, a stack copy, a nested copy, retrying FWAIT and all mask and flag pairs on copied images. A further 96 requests supply an incomplete extended context. The test requires `STATUS_INVALID_PARAMETER` before returning normally with a different ST(0). The [checker](../scripts/summarise-x87-edits.py) compares each of the [14,112 records](adaptive-x87/rev54/edits.csv) with a Ryzen signal frame and a separately calculated image. The Pixel uses the dynamically resolved address. The Wine bridge also tests the static import.

This test exposed two sources of repeated work. The dispatcher used to search for an exported function when a native callback was simply returning. It now recognises the return instruction before that search. The two known continuation addresses also avoid a per-call search. The [callback benchmark](../crates/hex-rune/tests/x87-callbacks.c) checks the resumed value, status word and fault count on every iteration.

The benchmark initially stopped inside MinGW's formatter after 256 correct callbacks. The [inline strlen stub](../crates/hex-charm/src/v2/mod.rs) used x11 for the zero-byte mask. That register holds the image base used to form subsequent guest addresses. Moving the mask to x7 preserves x11 through the inline return. The [bridge regression](../crates/hex-rune/tests/bridge.sh) keeps the MinGW formatter and runs the full 3,072 callbacks. The timed comparison uses the system formatter on both builds so the older release can finish the same work.

## Other instruction families

The [wide DIV and IDIV lowering](../crates/hex-charm/src/v2/emit.rs) specialises on the magnitude of the divisor at runtime. After the zero and overflow checks, each partial remainder is smaller than the divisor. A divisor of at most 32 bits permits two 32-bit quotient digits. A 33–48 bit divisor permits four 16-bit digits. Each step appends a digit of the dividend to the remainder, uses ARM UDIV and MSUB, then inserts the quotient digit into the vacated low bits. Only a complete result that passes the signed range check reaches RAX and RDX.

For larger divisors, HEX shifts the pair through carry and compares the resulting 65-bit value against the divisor. A carry guarantees that subtraction is required. Conditional compare and select avoid a data-dependent branch on every quotient bit. The [Z3 checks](../scripts/prove-wide-div.py) verify the [local bounds and single-bit step](adaptive-x87/div-proof.csv). They assume normal unsigned division for the larger digits. OMEN checks the emitted code with both signs at the 32-bit and 48-bit boundaries and unsigned dividends up to a quotient of 2⁶⁴−1. The physical probe measures unsigned division.

The [scalar conversion experiment](../crates/hex-omen/scalar-conversion.c) tests an integer rule for SSE2 and AVX conversions with all exceptions masked and absolute input below one. The converter treats signed zero and DAZ-flushed subnormals as exact zero. Every other admitted input sets PE. Truncation returns zero. Nearest-even returns a signed unit only above one half in magnitude. Directed rounding selects the signed unit only when the direction is away from zero. The [Ryzen results](adaptive-x87/scalar-conversion.csv) matched the proposed integer value and full MXCSR on 1,044,480 accepted cases across both source widths, both destination widths and both encodings. The guard rejected 4,096 cases including the endpoints, infinities and NaNs. This sample deliberately favours small magnitudes. It gives no estimate of how often the guard would succeed in an application.

The [ARM64 cost experiment](../crates/hex-omen/scalar-cost.c) narrows this to truncating a normal binary64 input to a signed 32-bit integer with exceptions masked and the inexact flag already set. It compares an ordinary FCVTZS sequence with the zero and overflow checks used by RUNE against two ways to return zero early for |x| < 1. One copies the bits from a floating-point register. The other loads them directly into an integer register. Both keep the guard constant outside the loop. This measures native ARM64 kernels separately from the translator.

For each target percentage, the generator chooses 4,096 signed inputs with magnitudes from 2⁻⁸ up to but excluding 256. The Pixel ran each sequence 128 times per sample, with one warm-up and 12 timed samples covering all six path orders twice. The benchmark checked the CPU before and after each run. It set the ARM inexact flag before timing and verified that the exception flags were unchanged afterwards. All 1,287 [sample checksums](adaptive-x87/scalar/samples.csv) matched [native CVTTSD2SI](adaptive-x87/scalar/reference.csv) on the Ryzen. This checks aggregate sums. The earlier x86 experiment compares each result. See the [binary hashes](adaptive-x87/scalar/binaries.txt) and [all 11 input mixes](adaptive-x87/scalar/summary.csv).

Each cell gives the ordinary median divided by the guarded median, first for the floating-point register and then for the integer load. A ratio above one favours the guard.

| Target share below one in magnitude | CPU 0 | CPU 4 | CPU 6 |
| --- | ---: | ---: | ---: |
| 0% | 0.731 / 0.741 | 0.812 / 0.913 | 0.801 / 0.824 |
| 50% | 0.932 / 0.965 | 1.015 / 1.127 | 1.018 / 1.063 |
| 100% | 1.147 / 1.497 | 1.330 / 1.499 | 1.366 / 1.500 |

I left the [SSE](../crates/hex-charm/src/v2/emit.rs) and [AVX](../crates/hex-charm/src/v2/isa.rs) conversion paths unchanged. Every core lost time when the guard always missed. At the 50% target, CPU 0 still lost time on both paths. A site with consistently small memory operands is worth profiling before adding this specialisation. The standalone test omits dispatch and the cost of establishing the guest MXCSR preconditions.

The [existing REP MOVSB path](../crates/hex-charm/src/v2/emit.rs) already uses a related guard. It copies 16 bytes forwards when both accesses stay within their pages and the destination does not follow the source by less than 16 bytes. For example, a destination one byte ahead must propagate the first byte across the copy. Loading a complete vector first would change the result. Near a page boundary HEX advances one byte at a time until a vector fits again. A backwards copy stays scalar.

The [copy probe](../crates/hex-rune/tests/x87-movsb.c) checks both directions, offsets from −32 to 32 and lengths from zero to 65 against a sequential byte model. It also places source or destination faults after zero to 64 completed bytes. The handler skips the remaining copy and checks the faulting address, read or write classification, direction and x87 status. The resumed code checks both pointers, RCX, every byte of the 8 KiB buffer and the original ST(0). These 8,840 copies include 260 faults. This checks synchronous progress on stable mappings. It does not measure copy throughput or establish inter-thread visibility during a vector store.

### Register-only sums of products

The [separate experiment](adaptive-x87/reductions/README.md) extends the guard to groups of scalar single-precision multiplies, copies, broadcasts, additions and subtractions. Two adjacent lanes can share an integer register for the exponent check. Rejecting a group leaves the inputs available for exact arithmetic. The [prototype](adaptive-x87/reductions/reduction.patch) is separate from the default build.

Revision 84 differed from the Ryzen on 4,433 of 32,768 short records and 39,283 of 393,216 extended records per trace mode. These differences affected the SSE results or MXCSR. The x87 and carry fields matched. The prototype matched every record under [QEMU](adaptive-x87/reductions/results.csv) and on the [physical Pixel](adaptive-x87/reductions/pixel.csv) in both modes. The [N-body timings](adaptive-x87/reductions/pinned/workloads.csv) improved over reduced HEX on CPUs 4 and 6 but still took 9.14% longer on CPU 0.

## Revision 88 and guarded speculative FP loops

Through revision 87, scalar N-body (`fp32_scalar_nbody`) remained 11.14% slower than reduced HEX on the efficiency core (CPU 0, Cortex-A55). Disassembly of the hot inner loop showed 69 ARM64 instructions per iteration versus 41 in reduced HEX: 28 instructions were per-operation `scalar_binary` / `scalar_pair` exponent guards (9 cross-domain `fmov` transfers, 9 `eor` shifts and 10 `tbz` branches), plus 7 `spec_fp` save/NaN-check instructions and 4 lazy-flag stores. On the in-order efficiency core, those cross-domain transfers and extra instructions could not be hidden behind the dependent `fsqrt`/`fdiv` chain.

Revision 88 extends the adaptive guarded-execution architecture to pure-load counted SSE/SSE2 reduction loops in [fploop.rs](../crates/hex-charm/src/v2/fploop.rs), using ARMv8-A hardware subnormal trapping instead of per-instruction software guards:

* **Runtime MXCSR specialization.** At loop entry (after one ordinary iteration has retired), HEX checks `(MXCSR & 0x9fc0) == 0x1f80` (all six SIMD exceptions masked, `DAZ = 0`, `FTZ = 0`; any rounding mode is admitted because `FPCR.RMode` already tracks `MXCSR.RC`).
* **Page-boundary trip budgeting.** For every contiguous linear read stream (`stride == access_bytes`), the completed ordinary iteration proves the current 4 KiB page readable. For `next_ptr = p0 + stride`, `(-next_ptr) & 4095` bytes stay within that proven 4 KiB page with no alignment assumption, guaranteeing zero memory faults inside the speculative chunk under single-threaded stable-RAM execution. Page crossings and loop tails fall through to the ordinary path.
* **Hardware subnormal/underflow guard (`FPCR.FZ = 1`).** Before the chunk, HEX checkpoints `FPCR`, `FPSR`, the loop index and all modified XMM registers on the host stack, enables `FPCR.FZ = 1` and clears `FPSR`. On ARMv8-A, `FPCR.FZ = 1` sets `FPSR.IDC` (bit 7) on any subnormal input, `FPSR.UFC` (bit 3) on any subnormal output (before rounding), and `FPSR.IOC` (bit 0) on invalid operations or signaling NaNs across both scalar and packed `.4s`/`.2d` instructions. Differential testing across 11,772 binary32 cases, 6,480 binary64 cases (all five operations and all four rounding modes) and 20 packed `.4s` subnormal-lane cases showed zero mismatches against the Ryzen 9 3900X whenever `(FPSR & 0x89) == 0` and outputs are non-NaN.
* **Static quiet-NaN reachability proof.** Because quiet NaNs do not raise `FPSR.IOC`, `fploop.rs` classifies monotonic accumulator lanes (lanes written only by self-reading binary FP operations) and verifies by backward dataflow that every FP-computed lane reaches at least one monotonic accumulator lane. Checking those accumulator lanes once at chunk exit (`fcmp`/`fccmp` and `fmax`/`fmaxv`) guarantees no quiet NaN can escape undetected on any iteration.
* **Exact rollback without thrashing.** On any `FPSR & 0x89` flag or exit NaN, the chunk restores `FPCR`, `FPSR`, the pre-chunk index and all modified XMM registers, then exits via `ExitKind::FpDeopt` so the dispatcher marks the loop `fp_exact` and finishes on the ordinary path in linear time. For `bench_fp32_scalar_nbody`, the tight speculative inner loop drops from 69 instructions to 28 instructions (versus 41 in reduced HEX).
* **General `MULSS` guarding.** With the hot N-body loop no longer paying per-instruction scalar guards, [emit.rs](../crates/hex-charm/src/v2/emit.rs) now routes general two-operand `MULSS` through `scalar_binary` alongside `MULSD`, closing the remaining scalar multiply `MXCSR.DE` gap exposed during differential testing.

### Pinned workloads with revision 88

The Pixel 7 Pro ran [72 uncontested launches](adaptive-x87/rev88/workloads/workloads.txt) alternating reduced HEX and revision 88 across CPUs 0, 4 and 6. All loader records, CPU observations and checksums passed. Negative percentages mean less elapsed time.

| [Workload](adaptive-x87/rev88/workloads/workloads.csv) | CPU 0 | CPU 4 | CPU 6 | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| Scalar N-body (`fp32_scalar_nbody`) | −20.18% | −35.08% | −37.18% | 12/12 |
| Scalar matrix multiplication (`fp64_scalar_matmul`) | −33.49% | −0.56% | −19.60% | 11/12 |
| Mixed x87 and SSE2 (`x87_legacy_fp`) | −19.06% | −44.26% | −43.71% | 12/12 |

### Revision 88 on the Pixel

All [32 dedicated x87 kernels](adaptive-x87/rev88/kernels.csv) matched the native Ryzen 9 3900X on result bits and status words on the Pixel 7 Pro and in [Wine replays](adaptive-x87/rev88/precision.csv) across both trace settings. Revision 88 won 193 of 200 alternating launch pairs. The three unsigned division kernels in the focused run were 14.279×, 9.680× and 1.668× as fast as reduced HEX. All [17 cross-workload checksums](adaptive-x87/rev88/cross/cross-check.txt) agreed across both DLLs and both CRT settings.

| Group | Kernels | Faster pairs | Reduced median divided by revision 88 median |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev88/focused/launches.csv) | 14 | 112/112 | [1.043× to 2.747×](adaptive-x87/rev88/focused/summary.csv) |
| [Variants](adaptive-x87/rev88/variants/launches.csv) | 8 | 31/32 | [1.124× to 1.541×](adaptive-x87/rev88/variants/summary.csv) |
| [Arrays](adaptive-x87/rev88/arrays/launches.csv) | 6 | 24/24 | [1.434× to 3.118×](adaptive-x87/rev88/arrays/summary.csv) |
| [Status (unpinned)](adaptive-x87/rev88/status/launches.csv) | 4 | 26/32 | [0.930× to 1.908×](adaptive-x87/rev88/status/summary.csv) |

In the unpinned status run, `statusMemory` lost 4 of 8 pairs (0.930× median) due to core placement variance; a separate [pinned status check](adaptive-x87/rev88/affinity/affinity.csv) across CPUs 0, 4 and 6 gave `statusMemory` ratios of 1.435×, 1.034× and 0.994× (and 1.166× to 2.093× across the other three status kernels).

### Revision 88 differential and host verification

The [loop fault fixture](../crates/hex-rune/tests/x87-fploop.c) runs both the N-body-shaped scalar+packed f32 kernel (across 4 rounding modes, both FTZ settings, normal commits, subnormal inputs, min-normal underflow, quiet NaNs, signaling NaNs, overflow and zero) and a binary64 dot-product kernel (across all 16 MXCSR modes), plus 20 protected-page faults straddling a 4 KiB boundary across all four input streams. Both the [Pixel trace-fusion capture](adaptive-x87/rev88/fploop/hashes.txt) and [single-block capture](adaptive-x87/rev88/single-fploop/hashes.txt) matched all 228 Ryzen records and 20 fault deliveries byte for byte, as did [QEMU Wine replays](adaptive-x87/rev88/fploop-qemu.csv) on both `max` and `cortex-a53` in both trace modes.

The [host checks](adaptive-x87/rev88/host-checks.txt) passed 120 workspace tests (including 4 `fploop` unit tests), 2 AArch64 worker tests, both Wine bridges (`v2` and `stage3a`), 190,914 OMEN native comparisons with 0 mismatches across 557 decoded mnemonics (including 144 new `fploop_reductions` cases), and QEMU replays of `x87-scaled`, `x87-stream` and `x87-chains` in both trace modes. The [release DLL](adaptive-x87/rev88/hashes.txt) has SHA-256 `4f24de0b2f8732d9369fc5271ffae97b2f56cce8a7d60cddd65b1c91869bba54`.

## Revision 87 and MMX store faults

Revision 86 stopped at the first MASKMOVQ in the new Win64 test with the unsupported byte sequence `0f f7 d5`. The reference descriptions for [MASKMOVQ](https://www.felixcloutier.com/x86/maskmovq) and [MOVNTQ](https://www.felixcloutier.com/x86/movntq) explain the byte selection and streaming hint. The zero-mask fault behaviour can vary by processor. I measured the order of the memory checks and x87 state changes directly on the Ryzen 9 3900X.

| Observation on the Ryzen | MASKMOVQ | MOVNTQ |
| --- | --- | --- |
| Unmasked x87 invalid operation pending | Deliver #MF first | Deliver #MF first |
| Protected destination | Report a write fault even for an empty mask | Report a write fault |
| TOP on fault and tags after resumption | Enter MMX state before the fault | Retain the previous x87 state |
| Success | Write the selected bytes and enter MMX state | Write all eight bytes and enter MMX state |

The [emitter](../crates/hex-charm/src/v2/x87/mmx.rs) reuses the pending exception guard and tag conversion. It reads physical register payloads even with a non-zero TOP. The implicit address uses RDI or the zero-extended EDI before adding any segment base. At a page crossing HEX checks both pages before storing. On one page it can use the first byte store as the permission check if that byte is selected. The remaining cases use the same atomic identity operation as the state image probes. An empty mask skips the data stores. A full mask uses a single 64-bit store. Partial masks use byte stores so a stale read cannot overwrite another thread's change to an unselected byte.

An [initial implementation](adaptive-x87/rev87/trial.csv) checked the last byte of a split MOVNTQ instead of the first byte of the inaccessible page. The destination and register image were correct, but 3,072 of 34,560 records reported the wrong address. The corrected version probes the page boundary. It uses ordinary ARM64 memory accesses and preserves HEX's ordering barriers. Cache bypass, device memory, watchpoints and concurrent remapping remain unqualified.

The [native fixture](../crates/hex-rune/tests/x87-stream.c) exercises five protection layouts and nine placements. For each placement it tests two MASKMOVQ forms, including an aliased data and mask register, and MOVNTQ. It sweeps all 256 masks, then repeats eight with an unmasked exception pending. Each record includes visible bytes, fault details, carry, control, status, full tags and all eight 80-bit register images after resumption. A [separate checker](../scripts/summarise-x87-stream.py) constructs the expected records from the measured Ryzen rules.

Each [Pixel capture](adaptive-x87/rev87/new-stream-check/stream.csv) and [single-block capture](adaptive-x87/rev87/single-stream/stream.csv) matched all 35,640 records. Each comprised 9,984 completions, 24,576 write faults and 1,080 pending exceptions. [Wine under QEMU](adaptive-x87/rev87/streams.csv) matched in both trace modes with LSE on the max CPU and with [exclusive loops on Cortex-A53](adaptive-x87/rev87/a53.txt). Replaying the first handset executable under QEMU also matched in both modes.

The [host checks](adaptive-x87/rev87/host-checks.txt) passed 116 workspace tests, two AArch64 worker tests, both Wine bridges and cache stress. [OMEN](../crates/hex-omen/src/suite.rs) adds 1,280 native cases covering five store forms per mask. These include address-size override with a non-zero high half of RDI, indexed and displaced addresses and a carry check after SFENCE. Across configurations OMEN reported 190,770 comparisons with repetitions, zero mismatches, 557 decoded mnemonics and 53,255,963 generated instructions checked. The [workspace and isolated DLLs](adaptive-x87/rev87/hashes.txt) both had SHA-256 `b8d59d5f93a7d29f5582a18b7e222bf44ae9a293f309ac28f77cda63352d9d71`.

### Revision 87 on the Pixel

All [32 kernel results and status words](adaptive-x87/rev87/kernels.csv) matched the native Ryzen on the Pixel 7 Pro. [Replaying the same executables](adaptive-x87/rev87/precision.csv) under Wine and QEMU also matched the native results with both trace settings. Each launch contributed five warm timings. Launch pairs alternated the engine order. Seven pairs lost time, including three of the eight memory status pairs. Each kernel's overall warm median improved.

| Group | Kernels | Faster pairs | Reduced median divided by revision 87 median |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev87/focused/launches.csv) | 14 | 111/112 | [1.058× to 2.850×](adaptive-x87/rev87/focused/summary.csv) |
| [Variants](adaptive-x87/rev87/variants/launches.csv) | 8 | 31/32 | [1.199× to 1.581×](adaptive-x87/rev87/variants/summary.csv) |
| [Arrays](adaptive-x87/rev87/arrays/launches.csv) | 6 | 24/24 | [1.335× to 2.913×](adaptive-x87/rev87/arrays/summary.csv) |
| [Status](adaptive-x87/rev87/status/launches.csv) | 4 | 27/32 | [1.031× to 2.076×](adaptive-x87/rev87/status/summary.csv) |

The three additional unsigned division timings in the focused run were 14.832×, 10.109× and 1.742× as fast as reduced HEX. All [17 cross-workload checksums](adaptive-x87/rev87/cross/cross-check.txt) agreed over the two engines with CRT intrinsics enabled and disabled. The streaming store fixture measures compatibility. The earlier DLL could not execute the masked operation, so there is no speed ratio for it.

## Revision 86 and control and status stores

The [memory status loop](../crates/hex-rune/tests/x87-status.c) writes the control and status words separately, then reloads both with a single 32-bit access. Combining the writes would lose a fault boundary. Instead, the [emitter](../crates/hex-charm/src/v2/x87/image.rs) uses the original base and displacement for each store. It still issues both stores and the reload. The [revision 84 code](adaptive-x87/rev86/baseline-true.bin.txt) executed twelve instructions before the aligned reload. The [revision 86 code](adaptive-x87/rev86/direct-true.bin.txt) executes six. The complete sample grew from 92 to 100 bytes. The ordered version of the sample was byte-identical across revisions.

* For a word at an even displacement, an even base proves that the two bytes belong to the same 4 KiB page. A protected page still faults on the actual store.
* An odd base takes the existing page check. If the access spans two pages, HEX verifies write access to both before changing the first byte. The control or status word lives in a separate register throughout the probes.
* Indexed, computed and out-of-range addresses, odd offsets and ordered accesses keep the previous path. The [code generation test](../crates/hex-charm/src/v2/x87/tests.rs) checks both no-wait instructions with and without LSE, under both ordering settings.

The [Z3 checks](adaptive-x87/rev86/guard-proof.csv) show that the scaled STRH offset preserves the address and that the combined branch condition selects exactly the page crossings, including address wraparound. They model 64-bit addresses, not page permissions or register allocation.

The [pinned revision 84 results](adaptive-x87/rev84/affinity/affinity.csv) showed a 3.9% increase in time on CPU 6 for the memory loop. CPUs 0 and 4 were faster than reduced HEX. [Revision 86](adaptive-x87/rev86/affinity/affinity.csv) beat reduced HEX on all twelve status and CPU combinations. The memory loop ratios were 1.482×, 1.034× and 1.044× on CPUs 0, 4 and 6. Each median uses ten warm samples from two launches. Each build had its own reduced comparison.

### Revision 86 on the Pixel

The Pixel 7 Pro alternated the order of the two engines between launch pairs. The [combined results](adaptive-x87/rev86/kernels.csv) exclude integer division. Each launch contributed five warm samples per kernel. All 32 x87 results and status words matched the native Ryzen, including all nine slower pairs. With default scheduling the memory status loop took 1.567 ms against 1.671 ms for reduced HEX. It won five of eight launch pairs.

| Group | Kernels | Faster pairs | Reduced median divided by revision 86 median |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev86/focused/launches.csv) | 14 | 108/112 | [1.044× to 2.791×](adaptive-x87/rev86/focused/summary.csv) |
| [Variants](adaptive-x87/rev86/variants/launches.csv) | 8 | 31/32 | [1.139× to 1.552×](adaptive-x87/rev86/variants/summary.csv) |
| [Arrays](adaptive-x87/rev86/arrays/launches.csv) | 6 | 24/24 | [1.469× to 3.208×](adaptive-x87/rev86/arrays/summary.csv) |
| [Status](adaptive-x87/rev86/status/launches.csv) | 4 | 28/32 | [1.067× to 2.296×](adaptive-x87/rev86/status/summary.csv) |

The [Wine replay](adaptive-x87/rev86/precision.csv) matched the four native outputs with both trace settings. The three additional unsigned divisions in the focused run matched and ran 14.674×, 10.018× and 1.739× as fast as reduced HEX. The [cross-workload run](adaptive-x87/rev86/cross/cross-check.txt) matched all 17 checksums across both DLLs and both CRT settings. The checksum run does not establish timing parity for each workload.

### Revision 86 fault and host checks

The [page test](../crates/hex-rune/tests/x87-split.c) adds word stores at byte offsets 2, 254, 4,088 and 8,184. Each targets either the start of a protected page or its preceding byte. The larger offsets also leave an invalid operation pending. All sixteen new cases reported the protected address and a write fault. None changed the accessible byte. The [970 native records](adaptive-x87/rev86/split.csv) include 946 faults. The Pixel matched with trace fusion [enabled](adaptive-x87/rev86/displaced-0/hashes.txt) and [disabled](adaptive-x87/rev86/displaced-1/hashes.txt). Before the extension the Pixel also matched [954 placements](adaptive-x87/rev86/split/hashes.txt) and [393,216 environment records](adaptive-x87/rev86/environment/hashes.txt).

The [successful store test](../crates/hex-rune/tests/x87-words.c) pairs every 16-bit control word with a permutation of the status words. Four stores use the offsets above. Four base addresses make one store at a time cross between writable pages. Two more give aligned and odd addresses without a crossing. The test checks the surrounding bytes, carry, overflow and the words against FXSAVE, then compares those words with the Ryzen. The [Pixel](adaptive-x87/rev86/words/hashes.txt) matched all 393,216 native records. Both [QEMU CPU models](adaptive-x87/rev86/words.txt) matched in each trace mode. Replaying the specific handset executable in both modes produced the same digest.

QEMU matched the extended test with LSE on the max model and with exclusive loads and stores on the Cortex-A53 model, each with both trace settings. A [mixed CPU experiment](adaptive-x87/rev86/cpu-switch.txt) reproduced an illegal instruction on the first FXSAVE when a Cortex-A53 process joined a Wine session started on max. Wine still reported LSE, LRCPC and LSE2 in its shared processor feature table. The reverse switch retained the smaller feature set. Use separate Wine sessions when changing CPU models and set `QEMU_CPU` for child processes too.

The [host checks](adaptive-x87/rev86/host-checks.txt) passed 115 workspace tests, two AArch64 worker tests, both Wine bridges and cache stress. OMEN reported zero mismatches across 186,930 comparisons including repetitions and verified 52,349,723 generated instructions. The [twenty additional fixtures](adaptive-x87/rev86/extra.csv) matched in both trace settings with a total of 55,356 fault deliveries. The [continuation replay](adaptive-x87/rev86/replay.csv) matched all 574,464 records over 24 configurations under Wine and QEMU. The [release DLL](adaptive-x87/rev86/hashes.txt) built in the workspace and in isolation had SHA-256 `35ca8f575982f40241cb650db2ca61095e79c662e3797bfe5f284749fde515ac`.

### OpenTTD 16.0 with revision 86

The Pixel ran [three engines](adaptive-x87/rev86/openttd/device-hashes.txt) from the same busy-network save. All [78 canonical saves](adaptive-x87/rev86/openttd/balanced.jsonl) matched the respective references at 20 and 100,000 ticks. The first round warmed the caches. The following twelve rounds included each of the six engine orders twice. Recorded battery temperatures ranged from 27.7 to 30.6 °C.

| [Warm median](adaptive-x87/rev86/openttd/balanced.csv) | Native ARM64 | Reduced HEX | Revision 86 | Change from reduced | Faster rounds |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 ticks | 2.243 s | 2.524 s | 2.496 s | −1.13% | 7/12 |
| 100,000 ticks | 4.714 s | 7.161 s | 7.014 s | −2.05% | 9/12 |
| Long minus short | 2.553 s | 4.595 s | 4.449 s | −3.16% | 9/12 |

Each interval subtracts the short run from the long run in the same round before taking the median. The percentage column compares medians. Taking the median of the twelve individual percentage changes instead gives −2.80% at 100,000 ticks and −4.59% for the interval. The [earlier comparison](#openttd-160-with-revision-84) had a small interval regression. The two runs have different baseline timings and do not isolate the contribution of the word-store change.

## Revision 84 and extended continuation

A Win64 guest can resume an edited x87 context by calling [NtContinueEx](https://ntdoc.m417z.com/ntcontinueex). On this Wine build, revision 83 treated the entry as ordinary guest code. The [same executable](adaptive-x87/rev84/comparison.csv) stopped at `CD 2E` on fault 9,345 in both trace modes. The first 9,344 faults exercise other recovery paths. The next one makes the first direct extended request.

The [resolver](../crates/hex-rune/src/continuation.rs) now looks up the optional export in the loaded ntdll during initialisation. It validates the ARM64EC destination and recognises both the public and redirected addresses. When the export is missing the previous entry points remain available. The dispatcher takes the x87 snapshot before transferring to the system entry. It leaves the second argument intact. The [test](../crates/hex-rune/tests/x87-edit.c) supplies either the alert value or a [continuation record](https://ntdoc.m417z.com/kcontinue_argument) selecting [resume](https://ntdoc.m417z.com/kcontinue_type) and optionally [alert delivery](https://ntdoc.m417z.com/kcontinue_flag_test_alert).

The new sender thread uses a real handle to the interrupted thread and waits for a request. The handler waits for confirmation that the callback was queued before it asks to resume. Each run with this option checks 5,152 callbacks, their target thread and their order. The checks include a three-callback chain, deferred delivery, a fault inside a callback and an alertable nested return. This controls when the sender acts. It does not test interruption at arbitrary instructions.

The [release matrix](adaptive-x87/rev84/release.csv) crosses three call forms, static and dynamic linkage, local and remote senders, and trace fusion on and off. All 24 runs under ARM64 Wine and QEMU matched the Ryzen signal frames and the [calculated images](adaptive-x87/rev84/cases.csv). That is 23,936 images per run, or 574,464 comparisons with repetitions. Linux provides the x87 state reference. The Windows-specific checks run in Wine.

The [independent replay](adaptive-x87/rev84/replay.csv) repeated all 24 configurations in a fresh Wine prefix. The [host checks](adaptive-x87/rev84/host-checks.txt) passed 114 workspace tests, two AArch64 tests under QEMU, both Wine bridges, code cache stress and 186,930 native comparisons including repetitions. The generated-code check examined 52,349,723 instructions. The workspace and isolated builds both produced SHA-256 `4c669dd82ce96f0987ee1d268f2731c71e6a62ad103684a7c0fd929796e5cdc0`.

The [physical Pixel tests](adaptive-x87/rev84/handset.csv) ran each of the three dynamically resolved forms with the remote sender and both trace settings. All 143,616 resumed images matched. The [loader traces](adaptive-x87/rev84/handset-loaders.txt) identify the DLL used in each run. Replaying the six handset executables in Wine under QEMU produced identical streams. The three digest columns use line feeds throughout.

### Revision 84 on the Pixel

The Pixel ran the same Win64 executable with the two DLLs in each pair, alternating the order by launch. Each launch supplied five warm samples per kernel after a discarded first trial. Ratios above one favour revision 84.

| Group | Kernels | Faster pairs | Reduced median divided by revision 84 median |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev84/focused/launches.csv) | 14 | 110/112 | [1.044× to 2.751×](adaptive-x87/rev84/focused/summary.csv) |
| [Variants](adaptive-x87/rev84/variants/launches.csv) | 8 | 30/32 | [1.293× to 1.687×](adaptive-x87/rev84/variants/summary.csv) |
| [Arrays](adaptive-x87/rev84/arrays/launches.csv) | 6 | 24/24 | [1.470× to 3.320×](adaptive-x87/rev84/arrays/summary.csv) |
| [Status](adaptive-x87/rev84/status/launches.csv) | 4 | 23/32 | [0.895× to 1.916×](adaptive-x87/rev84/status/summary.csv) |

The [revision 84 run](adaptive-x87/rev84/kernels.csv) improved 31 of 32 warm medians and won 187 of 200 pairs. The [memory status loop](../crates/hex-rune/tests/x87-status.c) accounted for seven of the thirteen slower launch pairs. The loop stores the control and status words in adjacent locations, then reads them back in one 32-bit load. Its 1.831 ms warm median compared with 1.638 ms for reduced HEX. The corresponding revision 83 run was 3.5% faster than reduced HEX. These measurements include frequency and scheduling effects.

The [Wine replay](adaptive-x87/rev84/precision.csv) reproduced the native values and status from all four Pixel executables with trace fusion both enabled and disabled. The [cross-workload run](adaptive-x87/rev84/cross/cross-check.txt) also matched the reduced build on 17 checksums with each CRT setting. The three unsigned division kernels in the [focused run](adaptive-x87/rev84/focused/summary.csv) matched the Ryzen and ran 14.239×, 9.667× and 1.681× as fast as reduced HEX. They are excluded from the x87 count.

### OpenTTD 16.0 with revision 84

The [three engines](adaptive-x87/rev84/openttd/device-hashes.txt) each ran 20 and 100,000 ticks from one busy-network save on the Pixel. All [78 canonical saves](adaptive-x87/rev84/openttd/balanced.jsonl) matched the references at the respective tick counts. The first round warmed the caches. Each of the six engine orders ran twice over the next twelve rounds. Recorded battery temperatures were 26.9 to 27.7 °C.

| [Warm median](adaptive-x87/rev84/openttd/balanced.csv) | Native ARM64 | Reduced HEX | Revision 84 | Change from reduced | Faster rounds |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 ticks | 2.167 s | 2.680 s | 2.641 s | −1.46% | 8/12 |
| 100,000 ticks | 4.682 s | 6.981 s | 6.936 s | −0.65% | 8/12 |
| Long minus short | 2.486 s | 4.280 s | 4.316 s | +0.82% | 5/12 |

Each difference is calculated within a round before taking the median. That estimate includes noise from two launches. It corresponds to 23,167 ticks per second for revision 84 and 23,358 for reduced HEX. The modest differences in opposite directions give little evidence for a change in simulation speed.

## Revision 83 and redundant exception clears

Revision 81 still wrote x87 status every time it executed FNCLEX. A following FNSTSW could then wait for that store. Revision 83 tests the zero-extended status for bits 0 to 7 or bit 15. If any are set, it clears them with the existing mask and writes the result. If all are clear, status already has the required value. The [guard checks](adaptive-x87/rev83/guard-proof.csv) include this equivalence, the SAHF bit selection and the halfword page test.

The [status benchmark](../crates/hex-rune/tests/x87-status.c) accumulates each observation over 262,144 iterations. Every launch has six trials. The first warms up the translator and is excluded. These [eight alternating launch pairs](adaptive-x87/rev83/status/launches.csv) against reduced HEX gave 40 samples per engine and kernel. All four results and status words matched the [native Ryzen run](adaptive-x87/rev83/status/native.txt). The reduced build got the initial comparison wrong in every kernel.

| Kernel | Reduced median | Revision 83 median | Speedup | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| FNSTSW AX, SAHF and carry | 1.933 ms | 0.889 ms | 2.174× | 8/8 |
| FNSTCW and FNSTSW to memory | 1.674 ms | 1.617 ms | 1.035× | 7/8 |
| Repeated FNCLEX and status read | 0.687 ms | 0.401 ms | 1.715× | 8/8 |
| Register comparison and carry | 3.681 ms | 3.062 ms | 1.202× | 8/8 |

I also tested an alignment branch before the page check. [Revision 82](adaptive-x87/rev82/host.txt) combined both changes. Its [unpinned run](adaptive-x87/rev82/status/summary.csv) improved repeated clears but took 6.7% longer than reduced HEX on the memory pair. Its [pinned memory results](adaptive-x87/rev82/affinity/affinity.csv) were faster on all three CPUs. Revision 83 omits that branch because the benefit varied with scheduling and it adds work to unaligned stores. Both revisions use the same check on a possible split.

[Revision 83 pinned results](adaptive-x87/rev83/affinity/affinity.csv) use two launch pairs per CPU. The [observed CPU masks](adaptive-x87/rev83/affinity/masks.txt) matched the requests. Repeated clears ran 1.295× to 1.717× as fast as reduced HEX. Eleven of twelve medians were lower. The memory pair on CPU 6 took 1.312 ms against 1.309 ms, a difference of about 0.2%. These timings cannot establish a gain on that core.

### Revision 83 on the Pixel

| Workload | Kernels | Faster launch pairs | Reduced time divided by revision 83 time |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev83/focused/launches.csv) | 14 | 110/112 | [1.043× to 2.740×](adaptive-x87/rev83/focused/summary.csv) |
| [Variants](adaptive-x87/rev83/variants/launches.csv) | 8 | 32/32 | [1.098× to 1.447×](adaptive-x87/rev83/variants/summary.csv) |
| [Arrays](adaptive-x87/rev83/arrays/launches.csv) | 6 | 24/24 | [1.594× to 3.570×](adaptive-x87/rev83/arrays/summary.csv) |
| [Status](adaptive-x87/rev83/status/launches.csv) | 4 | 31/32 | [1.035× to 2.174×](adaptive-x87/rev83/status/summary.csv) |

The three slower pairs were add64 on launch 6, inexact53 on launch 2 and statusMemory on launch 8. These measurements use the same Win64 executable for the two engines within each pair. The [three unsigned division probes](adaptive-x87/rev83/focused/summary.csv) retained native quotient and remainder bits and ran 1.660× to 14.327× as fast as reduced HEX. They are excluded from the x87 counts.

### Revision 83 verification

The [host run](adaptive-x87/rev83/host-checks.txt) passed 114 workspace tests, two AArch64 worker tests and 186,930 OMEN comparisons counting repeats across configurations. Disassembly checked 52,349,723 generated instructions. Both bridge tests passed on the separate tracing DLL, and cache stress passed after rebuilding the release DLL. The [Wine replay](adaptive-x87/rev83/precision.csv) used the four Win64 benchmark executables from the Pixel and matched native outputs in both trace settings after timing fields were removed.

All [17 cross-workload checksums](adaptive-x87/rev83/cross/cross-check.txt) agreed across the two DLLs with both CRT settings. This check used one launch per configuration.

The revision 83 DLL has SHA-256 `24e76b3fd48b0afc0a8c0e2c7575ee64be600b7ecf516890e2037168999cecdb`. It matched the isolated test build byte for byte. [Status samples](adaptive-x87/rev83/status/samples.txt) and [loader records](adaptive-x87/rev83/status/loaders.txt) retain the run order. The [environment checks](adaptive-x87/rev83/replay.txt) matched all 393,216 native records on the Pixel and in the Wine replay with trace fusion on and off.

[Split-store checks](adaptive-x87/rev83/split.csv) now also leave an unmasked invalid operation pending before FNSTCW or FNSTSW. Both must attempt the write. The handler saw status `b881` and the protected address, with no partial store. The Pixel and both QEMU configurations matched all 954 placements, including 930 faults. QEMU exercised the LSE and exclusive-loop implementations. The [additional Wine results](adaptive-x87/rev83/extra.csv) include these cases and cover 55,324 fault deliveries in 20 fixtures across the two trace settings.

### Pinned workloads with revision 83

The [72 launches](adaptive-x87/rev83/workloads/workloads.txt) alternated the two DLLs in pairs on the Pixel 7 Pro. All [loader records](adaptive-x87/rev83/workloads/loaders.txt), CPU observations and checksums passed. The table gives the [median time change within pairs](adaptive-x87/rev83/workloads/workloads.csv). Negative values are faster.

| Workload | CPU 0 | CPU 4 | CPU 6 | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| Mixed x87 and SSE2 | −18.53% | −44.45% | −45.06% | 12/12 |
| Scalar matrix multiplication | −32.79% | −0.26% | −19.94% | 10/12 |
| Scalar N-body | +11.14% | −7.40% | −2.13% | 7/12 |

Matrix multiplication split the CPU 4 pairs evenly. N-body took 733.30 ms against 658.87 ms on CPU 0 and lost all four pairs. Its inner loop uses scalar and packed SSE operations, including a dependent square root and divide. The mixed loop exercises both the x87 expression and scalar SSE arithmetic.

A separate OpenTTD trial stopped during round 11. The [60 saves from ten complete rounds](adaptive-x87/rev83/openttd-partial.csv) matched. The run is excluded from timing comparisons because the second block of six launch orders was incomplete.

## Revision 81 and status transfers

An x87 comparison can feed an integer branch through `FCOM ST(i)`, `FNSTSW AX` and `SAHF`. The first instruction writes C0, C2 and C3 in the x87 status word. The next copies that word to AX. The last copies five bits from AH into integer flags, including C0 into carry. For example, comparing zero with one must set carry. On the [status benchmark](../crates/hex-rune/tests/x87-status.c), reduced HEX reported equality instead. Every kernel starts with that comparison, so the same setup error affects all four reference checks.

### Exact register comparisons

The [emitter](../crates/hex-charm/src/v2/x87/mod.rs) checks pending exceptions before reading the operands. It rotates a duplicated physical tag word by twice TOP. Each high tag bit now identifies an empty or special logical operand. Either sends the unmodified state to the existing binary80 helper, which handles invalid operations, denormals, unordered results and the difference between FCOM and FUCOM. This relies on HEX reclassifying non-empty slots on restore and after MMX transitions.

For a zero or a finite normal, HEX forms an unsigned key from the sign/exponent field and the entire 64-bit significand. Both zeros map to the same key. Positive values sort above zero in increasing magnitude. Negative values sort below it in decreasing magnitude. The comparison looks at the low word only when the high words agree. This preserves differences of a single binary80 unit even around 1.0 and requires no ARM floating-point mode change. Pop and memory forms keep the general path.

The [proof script](../scripts/prove-x87-guards.py) checks [64 tag selections and two ordering properties](adaptive-x87/rev81/guard-proof.csv) for the model. The [native OMEN tests](../crates/hex-omen/src/suite.rs) exercise all eight register operands at every TOP, both signs of zero, neighbours that would narrow to the same double, special values and integer flags. The [comparison sweep](adaptive-x87/rev81/compare.csv) also exercises the general path.

### Observing state without waiting

FNSTCW, FNSTSW and FNCLEX neither wait for pending exceptions nor replace the last x87 instruction pointer or opcode. The register form updates just the low 16 bits of RAX. FNCLEX preserves TOP and C0 through C3. A word store that crosses a page checks both pages for write access before modifying either byte. The [split tests](adaptive-x87/rev81/split.csv) include fully inaccessible destinations and one accessible byte with the other page inaccessible or read-only. Earlier code passed the eight new cases on this phone. The guard removes reliance on the host completing a faulting store atomically.

The decoder reports x87 condition bits alongside integer flags. HEX now distinguishes them to avoid calculating a pending integer operation just to observe x87 state. The [SAHF emitter](../crates/hex-charm/src/v2/emit.rs) retains the old overflow flag when live and replaces SF, ZF, AF, PF and CF together. Materialising overflow can overwrite the register holding a cached memory address. HEX invalidates that address before a subsequent indexed load. The [threaded regression](../crates/hex-rune/tests/x87-sahf.c) exercises all byte alignments and both overflow outcomes.

### Restore and fault verification

The [environment test](../crates/hex-rune/tests/x87-environment.c) seeds live x87 state before each 14-byte or 28-byte FLDENV, 94-byte or 108-byte FRSTOR, FXRSTOR or FXRSTOR64. Odd strides visit every 16-bit input word once per form. These are 65,536 paired inputs per form. They do not exhaust combinations of fields. The observations cover both FX image layouts, the legacy environment, saved payloads, the upper bits of RAX, integer flags and the effect of clearing exceptions.

The Ryzen and Pixel produced [identical streams](adaptive-x87/rev81/checks.csv) for all 393,216 cases in both trace modes. Replaying the Pixel executables under Wine with QEMU gave the [same bytes](adaptive-x87/rev81/replay.txt). The [additional Wine tests](adaptive-x87/rev81/extra.csv) covered 20 fixtures and 55,308 fault deliveries across the two modes. The counts overlap some handset tests.

Both Pixel configurations also matched all 278,528 [stack images](adaptive-x87/rev81/stack.csv). Each passed 69,120 [exception priority cases](adaptive-x87/rev81/priority.csv) with 60,242 delivered faults. The priority test checks each operating system’s exception codes separately before comparing the common state. All [17 cross-workload checksums](adaptive-x87/rev81/cross-check.txt) agreed under both CRT settings. That run checked results only.

The [host checks](adaptive-x87/rev81/host.txt) passed 114 workspace tests, two AArch64 worker tests and 186,930 native OMEN comparisons counting repeats across configurations. Disassembly checked 52,347,989 instructions. The bridge tests used a separate trace build. The standalone worker raised an alignment fault on the initial unaligned indexed load. It has no Wine alignment recovery. The OMEN test now uses aligned addresses. The threaded Wine test checks all 32 offsets. The [QEMU logs](adaptive-x87/rev81/replay.txt) show four recoveries per run with LRCPC enabled. The tests also passed on the Cortex-A53 configuration without LSE or LRCPC. The [Pixel run](adaptive-x87/rev81/checks.csv) of the threaded test matched the Ryzen at all 32 offsets.

### Revision 81 on the Pixel

[Revision 81](adaptive-x87/rev81/host.txt) used the same reduced DLL as revision 78. The [manifest](adaptive-x87/rev81/verified.csv) records 225 verified hashes across 17 Pixel runs and one earlier comparison run. The [loader log](adaptive-x87/rev81/loaders.txt) identifies each DLL selection. Pairs alternate the order of engines. The first sample of six per launch is excluded from the medians.

| Workload | Kernels | Faster launch pairs | Reduced time divided by revision 81 time |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev81/focused/launches.csv) | 14 | 110/112 | [1.043× to 2.710×](adaptive-x87/rev81/focused/summary.csv) |
| [Variants](adaptive-x87/rev81/variants/launches.csv) | 8 | 31/32 | [1.150× to 1.482×](adaptive-x87/rev81/variants/summary.csv) |
| [Arrays](adaptive-x87/rev81/arrays/launches.csv) | 6 | 24/24 | [1.486× to 3.264×](adaptive-x87/rev81/arrays/summary.csv) |
| [Status](adaptive-x87/rev81/status/launches.csv) | 4 | 14/24 | [0.968× to 2.041×](adaptive-x87/rev81/status/summary.csv) |

[Revision 79](adaptive-x87/rev81/rev79/summary.csv) lowered the no-wait operations and SAHF directly. It still called the helper for each register comparison. The 262,144-iteration comparison loop took 10.122 ms against 3.685 ms for reduced HEX. With the exact register path, [revision 81](adaptive-x87/rev81/status/summary.csv) took 3.199 ms against 3.759 ms for reduced HEX. These are separate paired runs. The benchmark binaries differ only in timestamps. The register status transfer alone took 0.919 ms against 1.875 ms for reduced HEX. Memory status reads and repeated clears took 1.8% and 3.3% longer respectively.

The [CPU affinity runs](adaptive-x87/rev81/affinity/affinity.csv) used two pairs per CPU. All [observed masks](adaptive-x87/rev81/affinity/masks.txt) matched the requested CPU. Register transfer ranged from 1.94× to 2.09× and comparison ranged from 1.18× to 1.42×. Memory status reads ranged from 0.999× to 1.085×. Repeated clears won on CPU 0 but took 2.3% longer on CPU 4 and 4.2% longer on CPU 6.

## Revision 78 and scaled binary64 addition

A loop that computes `y[i] = x[i] * factor + y[i]` needs two roundings. A fused multiply-add can change the last bit and the exception flags. The [new translation](../crates/hex-charm/src/v2/scaled.rs) uses separate NEON multiplies and adds. It leaves the x87 stack untouched.

### When the loop can advance

The translator looks for a private counted loop with an invariant multiplier and one, two, three or six adjacent updates per trip. It needs a 64-bit index, a matching increment and compare, an immediate bound and a direct JNE back to the first load. Single-threaded translation must be active. Exact replay and remapped XMM registers exclude the shortcut. Disabling barriers for diagnostics cannot enable it.

One ordinary trip establishes readable input and writable output. Before the index increment, HEX checks alignment and computes the remaining bytes in both 4 KiB regions from the next addresses. At a page boundary the budget is zero. It compares offsets within pages, so a second mapping of the same physical memory cannot hide a dependency. Equal offsets can only overlap at corresponding lanes. Any smaller non-zero separation than 48 bytes forces scalar execution.

Six elements cover whole trips for every supported stride. HEX caps the byte budget at the remaining iteration count. A successful batch advances the guest index by six, leaves the last sum in the scalar destination with its high half clear, and keeps the multiplier unchanged. On a miss, the original ADD, CMP and JNE finish the most recent successful trip. This leaves the first unprocessed element for the ordinary guest instructions. Borrowed XMM registers are saved once per run of batches and restored on every exit.

These checks assume stable mappings and ordinary RAM. They do not establish safety for device memory, externally changing mappings or asynchronous interruption in the middle of the generated sequence.

### Which products can run in hardware

All six SIMD exception masks must be set. The factor, six source values and six addends must be signed zeros or finite numbers with unbiased exponents between −255 and 256 inclusive. The common case checks only high words. A failed exponent test admits zero only after checking the complete magnitude. This matters when accumulating into an initially zero array. A value with only its bottom bit set must still take the scalar path.

The smallest non-zero product is at least 2⁻⁵¹⁰. The largest rounded magnitude is at most 2⁵¹⁴. Even after cancellation the sum lies on a grid no finer than 2⁻⁵⁶². No non-zero subnormal or overflow is possible. The operations use the guest rounding mode, and masked inexact status can accumulate in any lane order. All checks precede arithmetic and stores for the batch. The [Z3 checks](adaptive-x87/rev78/guard-proof.csv) cover the local dispatch, page, alias and counter conditions. They do not verify the whole generated program.

The new [fault and arithmetic test](../crates/hex-rune/tests/x87-scaled.c) exposed a separate defect on the ordinary path. ARM's flush control cannot independently express MXCSR denormals-are-zero and flush-to-zero. With independent MULSD operands, revision 77 returned the right result bytes but had [240 incorrect MXCSR records](adaptive-x87/rev78/scaled.csv) in each Wine run under QEMU. The [scalar fallback](../crates/hex-charm/src/v2/x87/scalar.rs) now takes both inputs and rounds the full significand product directly to binary64. It preserves destination NaN priority, the denormal flag and the sign of a flushed zero. This also applies to register copies folded into a multiply and memory operands that have already been read.

The [native product test](../crates/hex-charm/src/v2/x87/tests.rs) compared 262,144 products with the Ryzen across 16 combinations of rounding, DAZ and FTZ. The Win64 loop test matched all 8,192 native Linux records in each translation mode on the Pixel and under QEMU. Each stream includes 384 faults at the first source load, addend read or store on a protected page. The handler checks the guest PC, access type, address, index, carry, live XMM registers and x87 stack, then changes memory to expose any repeated operation.

The [QEMU instruction log summary](adaptive-x87/rev78/scaled-paths.csv) counts distinct translated addresses containing selected instructions. Both the packed arithmetic and the secondary zero check appeared with trace fusion enabled. Single-block execution exercised the scalar path. These counts are separate from timing and do not measure the frequency of either path on Android.

### Revision 78 compatibility checks

The [host checks](adaptive-x87/rev78/host.txt) passed 113 workspace tests, two ARM worker tests and 181,545 OMEN case executions across configurations, counting repeats. Disassembly of 58,736,896 generated instructions found no forbidden registers or unknown encodings. The [new OMEN cases](../crates/hex-omen/src/suite.rs) cover MULSD with an independent source register, a memory source, a spilled destination or a folded register copy. The Wine bridge tests used a separate tracing build.

For the release DLL, the Pixel matched the Ryzen with trace fusion both enabled and disabled on the [stack](adaptive-x87/rev78/stack.csv), [comparison](adaptive-x87/rev78/compare.csv), [guard](adaptive-x87/rev78/guards.csv), [dependent arithmetic](adaptive-x87/rev78/chains.csv), [scalar sum](adaptive-x87/rev78/sums.csv), [sum fault](adaptive-x87/rev78/sumfault.csv) and [scaled addition](adaptive-x87/rev78/scaled.csv) streams. The [Wine replay](adaptive-x87/rev78/replay.txt) used the actual Win64 executables from the five arithmetic and comparison probes.

A [separate replay](adaptive-x87/rev78/extra.csv) compared 20 Linux x86-64 fixtures against Win64 under QEMU in both modes. It covered control-word changes, exception masks, handler edits, decimal conversion, tags, MMX and split accesses. All streams matched, including 55,292 fault deliveries across both modes. The row counts refer to output lines. Several fixtures pack multiple observations into each line, and some overlap the Pixel checks.

### Matrix experiments on the Pixel

Each entry is the median change in elapsed time within four alternating launch pairs against reduced HEX. Negative values mean less time. The [trial record](adaptive-x87/rev78/matrix-trials.csv) identifies each binary. The [individual launches](adaptive-x87/rev78/matrix-samples.csv) include the CPU observations and checksums.

| Prototype | CPU 0 | CPU 4 | CPU 6 |
| --- | ---: | ---: | ---: |
| Six elements with corrected MULSD | −28.75% | +5.91% | −14.80% |
| Twelve elements and a six-element tail | −29.57% | +5.03% | −12.65% |
| Read floating-point status after each batch | −47.74% | +19.46% | +15.42% |
| Wait for 16-byte store alignment on odd strides | −30.19% | +7.61% | −10.59% |
| Accept signed zeros in either array | −33.51% | −0.56% | −18.24% |
| Also accept a zero factor and advance pointers in the load and store | −32.25% | −0.40% | −19.47% |

The final design uses the last approach. Both zero-aware prototypes split the CPU 4 pairs evenly. The status-register experiment was fastest on CPU 0 but slowed both larger cores. The first trial in the raw record, `wide`, used revision 77 as its comparator and still had the scalar flag defect. It is excluded from this table. The final build has additional operand checks at translation time and was measured separately.

### Revision 78 on the Pixel

The [revision 78 build manifest](adaptive-x87/rev78/hashes.txt) identifies the DLL by SHA-256 `848026da03b447d619b6837cc788c463f2795a16904ac1ace411c8337a373a16`. The [file manifest](adaptive-x87/rev78/verified.csv) covers 257 hashes across 20 runs. The [loader log](adaptive-x87/rev78/loaders.txt) records the DLL selections. The Ryzen 9 3900X supplied the result and status reference. The Pixel 7 Pro ran both DLLs on the same Win64 executable in alternating order. Each launch contributed five warm samples after a discarded first sample. The speedup is reduced HEX's warm median divided by revision 78's. A pair counts as a win only if revision 78's median within that launch is lower.

| Group | Kernels | Faster pairs | Warm median speedup |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev78/focused/launches.csv) | 14 | 111/112 | [1.033× to 2.756×](adaptive-x87/rev78/focused/summary.csv) |
| [Other expressions and control changes](adaptive-x87/rev78/variants/launches.csv) | 8 | 31/32 | [1.103× to 1.457×](adaptive-x87/rev78/variants/summary.csv) |
| [Indexed reductions](adaptive-x87/rev78/arrays/launches.csv) | 6 | 24/24 | [1.432× to 3.086×](adaptive-x87/rev78/arrays/summary.csv) |

All 28 x87 kernels matched the native result bits and status. Reduced HEX differed on seven values and 18 status words. Two launch pairs were slower, both in round three. `add64` took 0.5446 ms against 0.5377 ms and `memoryDiv53` took 1.7912 ms against 1.7034 ms. The three [unsigned division chains](adaptive-x87/rev78/focused/summary.csv) also matched native and ran 14.336×, 9.591× and 1.654× as fast. They are excluded from the x87 totals.

The four [standalone scalar addition and subtraction kernels](adaptive-x87/rev78/scalar-add/summary.csv) matched the Ryzen and ran 1.307× to 1.431× as fast, winning all [16 launch pairs](adaptive-x87/rev78/scalar-add/launches.csv). All [17 cross-workload checksums](adaptive-x87/rev78/cross-check.txt) agreed across both DLLs and both CRT settings. This checks the two HEX implementations against one another.

The [pinned workload measurements](adaptive-x87/rev78/workloads/workloads.csv) use the median of percentage time changes within four pairs on each CPU. The [individual samples](adaptive-x87/rev78/workloads/workloads.txt) include affinity observations and checksums.

| Workload | CPU 0 | CPU 4 | CPU 6 | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| Mixed x87 and SSE2 | −17.77% | −44.43% | −46.16% | 12/12 |
| Scalar matrix multiplication | −33.68% | −1.05% | −19.49% | 12/12 |
| Scalar N-body | +11.06% | −4.87% | −2.98% | 8/12 |

Matrix multiplication went from losing every pair in revision 77 to winning every pair here. The CPU 4 margin is small and the earlier trials split evenly, so a repeat could reverse it. N-body took 734.69 ms against 666.63 ms on CPU 0 and lost all four pairs there. Its inner loop uses single-precision arithmetic and a dependent square root and divide. The binary64 scaled-add shortcut cannot accelerate that loop.

### OpenTTD 16.0 with revision 78

The Pixel ran native ARM64, reduced HEX and revision 78 from the [same save](adaptive-x87/rev78/openttd/device-hashes.txt). Each of the 13 rounds included a 20-tick run and a 100,000-tick run per engine. All 78 processes exited successfully. All [canonical save hashes](adaptive-x87/rev78/openttd/balanced.jsonl) matched at each tick count. The timing comparison excludes the first round.

| [Warm median](adaptive-x87/rev78/openttd/balanced.csv) | Native ARM64 | Reduced HEX | Revision 78 | Change from reduced | Faster rounds |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 ticks | 2.163 s | 2.630 s | 2.616 s | −0.51% | 8/12 |
| 100,000 ticks | 4.767 s | 6.925 s | 6.958 s | +0.48% | 3/12 |
| Long run minus short run | 2.623 s | 4.278 s | 4.390 s | +2.63% | 4/12 |

Subtracting the short time from the long time within each round estimates the simulation cost. Comparing the medians of these differences gives the 2.63% increase. Taking the median of the twelve within-round percentage changes gives a 1.24% increase. The previous revision's long-run comparison went the other way. Separate runs against reduced HEX do not identify the cause of this change.

## Revision 77 and x87 condition codes

The earlier tests usually started with clear condition codes. That hid two opposite errors. Clearing an already clear bit looked correct, as did leaving it alone. The [native register test](../crates/hex-charm/src/v2/x87/tests.rs) now starts each case twice, with the four condition bits clear and with all four set. It covers 56 instructions, eight TOP positions, all 256 physical occupancy patterns and four exception masks. Those 917,504 comparisons matched the Ryzen. A further 28,672 cases for FSIN, FCOS, FSINCOS and FPTAN started with an occupied stack and all four condition bits set. All 28 operands matched for every exception mask and rounding mode, including status, tags, stack payloads and integer flags. Together these tests check the software evaluator directly.

For the translated tests, the Ryzen ran a Linux executable and the Pixel ran a separately compiled Win64 executable. The same Win64 tests also ran in Wine under QEMU. Each count below is per run. Both settings of trace fusion produced identical records. The [hashes](adaptive-x87/rev77/differences.csv) and [loader records](adaptive-x87/rev77/comparison-loaders.txt) identify the QEMU comparisons. The revision 66 column here is a fresh replay in QEMU.

| Test | Records | Revision 66 differences | Revision 77 differences on Pixel and QEMU |
| --- | ---: | ---: | ---: |
| [Stack and condition codes](../crates/hex-rune/tests/x87-stack.c) | 278,528 | [17,408](adaptive-x87/rev77/rev66-stack.csv) | [0](adaptive-x87/rev77/stack.csv) |
| [Register and memory comparisons](../crates/hex-rune/tests/x87-compare.c) | 155,648 | [14,400](adaptive-x87/rev77/rev66-compare.csv) | [0](adaptive-x87/rev77/compare.csv) |
| [Dependent scalar operations](../crates/hex-rune/tests/x87-chains.c) | 1,048,576 | [81,312](adaptive-x87/rev77/rev66-chains.csv) | [0](adaptive-x87/rev77/chains.csv) |

### Which bits survive

The [instruction evaluator](../crates/hex-charm/src/v2/x87/mod.rs) now carries the instruction's condition codes into a pending exception image even if the operation cannot write a destination or pop. The observed behaviour belongs to the Ryzen profile.

* FFREE clears C1 even if the slot is already empty. Revision 66 retained the old bit in 4,096 records.
* All eight FCMOV conditions preserve C1 for occupied operands, whether or not the move is taken. A stack underflow clears it. This accounts for 8,192 records.
* FCOMI, FCOMIP, FUCOMI and FUCOMIP follow the same rule. Each differed in 3,600 records. The integer flags already agreed, including when an unmasked exception suppressed the pop.
* FSIN, FCOS, FSINCOS and FPTAN clear C2 on the tested stack faults. Revision 66 lost that update on 5,120 suppressed instructions. The stack payloads and occupancy agreed throughout.

The comparison test varies the invalid and denormal masks independently, starts with an existing sticky divide-by-zero bit and checks both physical operands, including a popped slot. It includes NaNs, infinities, signed zeros, tiny numbers, non-canonical encodings, empty operands, FTST and memory comparisons against floating-point and integer data. It samples status before a subsequent waiting instruction could deliver the exception.

### Sharing a guard across two sums

The [scalar translator](../crates/hex-charm/src/v2/x87/scalar.rs) accepts two consecutive single- or double-precision additions or subtractions into the same destination. A self-product may precede them. The inputs must be resident in host registers. An internal branch target, speculative save or check boundary, or conflicting temporary stops the combination. The output still observes each rounding in order, including when either source aliases the running result. There is no reassociation or fused multiply-add.

* The two highest exponent bits must differ for each distinct input. In binary32 that gives unbiased exponents from −63 to 64. All are multiples of 2⁻⁸⁶. In binary64 the range is −511 to 512 and the spacing is at least 2⁻⁵⁶³. Both sums keep that common spacing, even on cancellation. A nonzero result cannot be subnormal and there is room for both carries.
* A leading square has a tighter guard. Its three leading exponent bits must be `011` or `100`. This keeps even the smallest square on the same grid and leaves room above the largest product. The check runs before the multiply so that a rejected operand cannot leave host exception flags behind. A separate check covers a square translated on its own.
* A second check admits either sign of zero. Otherwise the evaluator consumes the original bits, handles each operation separately and propagates sticky flags. It rounds the full integer product directly to binary32 or binary64. In upward rounding a tiny square can reach the smallest normal number while still signalling underflow. The Ryzen flushes that result to zero when FTZ is set. A [separate native test](../crates/hex-charm/src/v2/x87/tests.rs) checks 262,144 squares across the exponent boundaries and MXCSR modes.

The [Z3 model](../scripts/prove-x87-guards.py) checks both exponent tests and each possible rounding neighbour. A finer spacing already represents the exact sum. A coarser spacing divides the power-of-two limit on the sum, so rounding up cannot cross that limit. Applying this twice allows a carry at each step. These [local checks](adaptive-x87/rev77/guard-proof.csv) do not model emitted machine instructions, exception delivery or NaN selection.

The first square experiment reduced execution time but left the previous multiply behaviour intact. It reproduced all 81,312 divergent records in the new fixture. Correcting only the combined sequence left 66 failing OMEN cases per configuration where the square could be translated separately. The final test includes resident and spilled standalone destinations. The [chain fixture](../crates/hex-rune/tests/x87-chains.c) checks all 128 destination bits, MXCSR, carry, x87 status and the value of a live x87 register. It uses all four rounding modes and both settings of DAZ and FTZ, with arithmetic exceptions masked.

### Selecting the scalar changes

On the Pixel, each [prototype](adaptive-x87/rev77/prototypes.csv) ran four times per CPU against revision 66 in alternating order. The [individual samples](adaptive-x87/rev77/prototype-samples.csv) include DLL hashes, loader lines, checksums and affinity observations. Negative percentages mean less elapsed time. The runs compared each prototype to revision 66, so the differences between rows are not isolated component costs.

| Prototype | Workload | CPU 0 | CPU 4 | CPU 6 |
| --- | --- | ---: | ---: | ---: |
| Two guarded sums | N-body | −3.74% | −2.36% | −5.21% |
| Leading square before guard, rejected | N-body | −5.97% | −14.95% | −8.64% |
| Guard before square with exact fallback | N-body | −4.53% | −16.03% | −12.61% |
| Also simplify an intervening shuffle | N-body | −4.86% | −25.81% | −19.02% |
| Test memory operand first, rejected | Matrix | +3.15% | +0.74% | −0.84% |

When a scalar operation separates a full XMM copy from a broadcast, HEX retains the copy. If neither input has changed, the [translator](../crates/hex-charm/src/v2/mod.rs) emits one ARM DUP for the shuffle. The separate experiment that changed the order of two memory arithmetic checks won only four of 12 pairs. Revision 77 keeps the previous order.

### Revision 77 on the Pixel

The [release DLL](adaptive-x87/rev77/hashes.txt) has SHA-256 `ad597c5d8db2b33b736503bc6d1a926965fa4b2269efcedd9a4c6280b724e0aa`. The baseline is the reduced implementation from the base commit. The [device](adaptive-x87/rev77/workloads/device.txt) ran Android 17. All elapsed times here come from the handset.

All 28 x87 kernels matched the Ryzen on result bits and status. Each launch contributed five warm samples. The speedup is the reduced median divided by the revision 77 median for that kernel. The pair count compares the medians within each matched launch.

| Group | Kernels | Faster pairs | Warm speedup |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev77/focused/launches.csv) | 14 | 111/112 | [1.043× to 2.756×](adaptive-x87/rev77/focused/summary.csv) |
| [Other expressions](adaptive-x87/rev77/variants/launches.csv) | 8 | 32/32 | [1.100× to 1.548×](adaptive-x87/rev77/variants/summary.csv) |
| [Indexed reductions](adaptive-x87/rev77/arrays/launches.csv) | 6 | 24/24 | [1.623× to 3.476×](adaptive-x87/rev77/arrays/summary.csv) |

The only slower pair was the third launch of `negative53`, at 0.5374 ms against 0.5269 ms. The [unsigned division chains](adaptive-x87/rev77/focused/summary.csv) also matched native and ran 14.448×, 9.829× and 1.673× as fast, in order of increasing divisor width.

Separate [scalar loops](adaptive-x87/rev77/scalar-add/summary.csv) ran 1.052× to 1.200× as fast. The [cross-workload checksums](adaptive-x87/rev77/cross-check.txt) matched on all 17 kernels across both DLLs and both CRT settings. This checks agreement between builds. The native numerical fixtures supply the independent reference.

The [pinned tests](adaptive-x87/rev77/workloads/workloads.csv) used four pairs per CPU with alternating launch order. The [observations](adaptive-x87/rev77/workloads/workloads.txt) include a count of samples of the allowed CPU list, elapsed time and checksum. These are medians of percentage changes within pairs. A negative number means the candidate took less time.

| Workload | CPU 0 | CPU 4 | CPU 6 | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| Mixed x87 and SSE2 | −19.38% | −44.64% | −45.26% | 12/12 |
| Scalar N-body | +11.69% | −1.95% | −3.35% | 8/12 |
| Scalar matrix multiplication | +3.47% | +12.50% | +18.10% | 0/12 |

The N-body loop improved on CPUs 4 and 6 in every pair. On CPU 0 the median elapsed time was 735.71 ms against 658.86 ms. Matrix multiplication remains slower on all three CPUs. These small samples establish a local result for these binaries and this device. Frequency, temperature and scheduling may vary between runs.

The [host checks](adaptive-x87/rev77/host.txt) include 110 workspace tests, two ARM worker tests and 179,241 OMEN case executions across configurations. OMEN reported zero mismatches. Disassembly covered 58,633,156 generated instructions. The two Wine bridge runs used the separate trace DLL identified in the same log. The [scalar replay](adaptive-x87/rev77/replay.txt) used the release build and matched the handset with trace fusion on and off, including 512 handled memory faults in each mode. I verified [229 file hashes](adaptive-x87/rev77/verified.csv) across 18 handset runs and retained the [handset loader records](adaptive-x87/rev77/loaders.txt).

### OpenTTD 16.0 with revision 77

The [device hashes](adaptive-x87/rev77/openttd/device-hashes.txt) identify the executable, starting save and both HEX builds. The Pixel ran all three engines directly on Android for 13 rounds. All [78 canonical save hashes](adaptive-x87/rev77/openttd/balanced.jsonl) matched their respective references. After the initial round, each engine order appeared twice. Battery temperatures sampled during the runs ranged from 26.2 to 27.3 °C.

| [Warm median](adaptive-x87/rev77/openttd/balanced.csv) | Native ARM64 | Reduced HEX | Revision 77 | Change from reduced | Faster rounds |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 ticks | 2.205 s | 2.694 s | 2.739 s | +1.68% | 4/12 |
| 100,000 ticks | 4.780 s | 7.055 s | 7.004 s | −0.73% | 8/12 |
| Long run minus short run | 2.587 s | 4.342 s | 4.250 s | −2.13% | 9/12 |

Subtracting the short run from the long run in each round estimates the time spent advancing the simulation. The median of the percentage changes within rounds was −2.18% on this measure. The full long run saved about 51 ms by warm median. Several pairs went the other way. This is evidence of similar end-to-end performance on this workload, with uncertainty about the size of any improvement.

## Revision 66 and store exception priority

Consider an empty x87 stack, an unmasked invalid-operation exception and an inaccessible destination for `FSTP m32`. The Ryzen faults at the store with the original status word `3f00`. Revision 64 skipped the write check, resumed past the instruction and reported `bdc1` instead. The [first differing records](adaptive-x87/rev66/examples.txt) show the same issue for 14 floating-point, integer and packed decimal store forms.

The [new test](../crates/hex-rune/tests/x87-priority.c) distinguishes three steps.

1. An already pending unmasked exception interrupts a waiting instruction before any operand access. Non-waiting controls and memory-only SSE conversions have their own tests.
2. A new conversion exception can suppress the data write. The destination still has to pass its write check. An access fault must leave the original status, tags and memory visible to the handler.
3. If the destination is writable, the conversion determines whether to write and pop. When an exception suppresses the store, HEX publishes the new status and retains the old tags. A separate set of 6,272 retries changes only RDX in the handler and repeats the original instruction. Each result must match an uninterrupted store to the new address.

Revision 64 missed [5,036 write faults](adaptive-x87/rev66/misses.csv) on both QEMU and a physical Pixel 7 Pro. Of these, 1,750 involved inaccessible memory, 1,750 involved read-only memory and 1,536 involved a retry. The [integer helper](../crates/hex-charm/src/v2/x87/mod.rs) now stages the new status with the existing tags in its private result. The [emitter](../crates/hex-charm/src/v2/x87/image.rs) checks the first byte on each touched page in address order on the suppressed path. It uses an atomic add of zero on ARM with LSE, or a byte-exclusive retry loop otherwise.

Revision 65 passed all these tests under QEMU, including a Cortex-A53 configuration without LSE. On the Pixel, [two FISTP m64 cases](adaptive-x87/rev66/partial-stores.txt) still changed five bytes before raising a write fault. Both stores started five bytes before a protected page. In one case the source was exactly one. In the other it was the smallest positive normal binary80 number. The same partial writes did not appear in the earlier revision 64 sample. Their absence in one run is insufficient evidence that a single ARM store is safe.

Revision 66 also probes both pages before an ordinary split store. Ordinary single-page stores require no extra memory access. In [fused stack expressions](../crates/hex-charm/src/v2/x87/window.rs) each displacement is a multiple of eight. A single check for an aligned guest RSP protects all the eight-byte stores. Unaligned stacks run through the individual translations, including FLDCW when present. A private loop can reuse its proof only while RSP is invariant. A rejected key rechecks alignment before the ordinary fast path.

This assumes stable mappings and ordinary RAM. An atomic identity update preserves the byte value across concurrent writes but can dirty a page, trigger copy-on-write or affect a watchpoint. Device memory and concurrent permission changes remain unqualified.

The [69,120 records](adaptive-x87/rev66/priority.csv) include 8,192 combinations of flags, masks and stack-fault state at FWAIT. The other cases cover 31 instruction forms. The test checks the faulting PC, access type and address, including byte 511 for a blocked FX image. It records the control word, status word and abridged physical tags at delivery and after resumption, plus 16 bytes around the writable destination. It does not compare every register payload in this test.

The [checker](../scripts/summarise-x87-priority.py) validates 33,580 access faults, 26,662 pending exceptions and 8,878 completions without a trap. Linux x86-64 groups denormal operands with underflow and reports divide by zero ahead of denormals. HEX distinguishes a stack fault from other invalid operations and uses the first unmasked flag for its Windows exception code. The test checks those codes separately. Native Linux establishes the hardware behaviour here. Native Windows exception selection still needs a Windows reference.

[Both Pixel runs](adaptive-x87/rev66/priority-logs.txt) matched the native state and memory records. Each recorded 60,242 faults. The Wine replays with and without LSE produced the same Windows records with trace fusion both enabled and disabled. The [arithmetic exception sweep](adaptive-x87/rev66/exceptions.csv), [page-boundary test](adaptive-x87/rev66/split.csv) and [writable placements](adaptive-x87/rev66/writable.txt) provide separate checks.

The [stack test](../crates/hex-rune/tests/x87-unaligned.c) uses a private temporary stack, all eight byte alignments and six expressions, including a repeated sum, multiplication, square root and a change of precision. It checks the carry flag, faulting PC and stack pointer, the status and abridged tags, the physical MM6 and MM7 payloads, and any bytes written before a fault. The [code generation tests](../crates/hex-charm/src/v2/x87/tests.rs) check the actual branch targets against the guest instruction map.

All [576 stack cases](adaptive-x87/rev66/unaligned.txt) matched the Ryzen on the Pixel and in Wine under QEMU, with trace fusion on and off. Each run took 384 write faults. The writable cases completed five loop iterations at each alignment.

### Revision 66 on the Pixel

The [release DLL](adaptive-x87/rev66/hashes.txt) has SHA-256 `6863ddf19112ddd51267adab8f45b8fe54aff012de92ccd27a961473b629f69e`. The reduced DLL came from the base commit. Both ran on a USB-connected Pixel 7 Pro with Android 17. QEMU timings are excluded.

All 28 dedicated x87 kernels matched the native Ryzen result bits and status words. The arithmetic group ran eight pairs of launches, the other groups four pairs each. Each launch contributed five timed samples per kernel after warm-up.

| Test | Kernels | Faster pairs | Reduced median divided by revision 66 median |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev66/focused/launches.csv) | 14 | 110/112 | [1.048× to 2.743×](adaptive-x87/rev66/focused/summary.csv) |
| [Other expressions](adaptive-x87/rev66/variants/launches.csv) | 8 | 31/32 | [1.069× to 1.478×](adaptive-x87/rev66/variants/summary.csv) |
| [Indexed reductions](adaptive-x87/rev66/arrays/launches.csv) | 6 | 24/24 | [1.616× to 3.368×](adaptive-x87/rev66/arrays/summary.csv) |

Three individual pairs were slower. The launch medians rose from 0.5268 to 0.5284 ms for `add64`, 0.5275 to 0.5322 ms for `tiny64` and 0.7143 to 0.7495 ms for `multiply53`. All three kernels improved over reduced HEX when pooling the timed samples for each build.

The [three wide division chains](adaptive-x87/rev66/focused/summary.csv) matched the native results and ran 14.254×, 9.590× and 1.686× as fast. The [scalar SSE register loops](adaptive-x87/rev66/scalar-add/summary.csv) also matched the native reference. Single-precision addition took 2.6% longer. The other three loops ran 1.112× to 1.160× as fast.

The [pinned comparison](adaptive-x87/rev66/workloads/workloads.csv) used four pairs per workload on each CPU with alternating launch order. The runner checked the main thread’s affinity, engine, DLL and checksum for all [72 launches](adaptive-x87/rev66/workloads/workloads.txt). Negative numbers mean the candidate took less time.

| Median change in elapsed time within pairs | CPU 0 | CPU 4 | CPU 6 |
| --- | ---: | ---: | ---: |
| Mixed x87 and SSE2 | −19.23% | −44.33% | −44.06% |
| Scalar matrix multiplication | +4.85% | +13.29% | +15.33% |
| Scalar N-body | +18.74% | +27.92% | +21.36% |

The legacy loop won every pair. Reduced HEX won all 24 scalar pairs. These tests measure the cost of the complete candidate relative to the base. They cannot isolate the cost of checking page boundaries.

The [host log](adaptive-x87/rev66/host.txt) covers 107 workspace tests, two ARM worker tests under QEMU and 172,284 OMEN case executions across configurations. OMEN reported no mismatches. The disassembly scan checked 58,091,029 generated instructions. The trace build used for bridge tests has a different hash from the release used for timings.

I checked [299 hashes](adaptive-x87/rev66/verified.csv) across 23 revision 66 handset runs and retained the [DLL loader lines](adaptive-x87/rev66/loaders.txt). The [guard tests](adaptive-x87/rev66/guards.csv) matched all 579,584 cases in each trace mode. The [scalar sums](adaptive-x87/rev66/sums.csv) and [faults](adaptive-x87/rev66/sumfault.csv) matched native execution and the [separate Wine replay](adaptive-x87/rev66/replay.txt). All [17 workload checksums](adaptive-x87/rev66/cross-check.txt) agreed between the two builds with CRT intrinsics both enabled and disabled. The application comparison below used revision 64.

## Revision 64 and scalar arithmetic

### Checking for NaNs only on the fallback

In the Pixel matrix workload, the inner loop multiplies two doubles, adds a value from memory and writes the sum back. The [scalar guard](../crates/hex-charm/src/v2/x87/scalar.rs) already checks both inputs to the add. A finite product inside the guard and a finite addend inside the guard cannot produce a NaN. This also holds on the retry path that accepts signed zero. The [speculative execution code](../crates/hex-charm/src/v2/mod.rs) previously checked that result again before the store.

The translator now moves the final NaN check to the exact helper return only when the window checks a single scalar of the right width, mapped to the actual destination, and no other code intervenes. A NaN can still come from the multiplication. The guard rejects it, the helper runs, and the comparison can still trigger replay from the original checkpoint. A lane insert, an additional live result or a packed check keeps the original comparison. The [code generation test](../crates/hex-charm/src/v2/x87/tests.rs) inspects both branch placements. The [OMEN cases](../crates/hex-omen/src/suite.rs) compare native and translated execution across four operations, four rounding modes and twelve input triples.

For a memory addend, the [emitter](../crates/hex-charm/src/v2/emit.rs) loads the raw operand once into an integer register, then copies it to the floating-point register. It uses the original bits for the exponent test and any fallback. The existing memory ordering and guest fault address still apply. A register source retains its original path.

### Selecting the implementation

I compared four prototypes directly with revision 63 on the same Pixel. Each used the deferred NaN check. The [paired results](adaptive-x87/rev64/prototypes.csv) show the median time change within four alternating pairs per CPU. The [96 launch records](adaptive-x87/rev64/prototype-samples.csv) include DLL hashes, loader lines, CPU mask sample counts and checksums.

| Matrix prototype | CPU 0 | CPU 4 | CPU 6 |
| --- | ---: | ---: | ---: |
| Move the NaN check only (cold) | −12.53% | −11.78% | −8.98% |
| Pack the two exponent tests in one vector (pack) | −0.09% | −18.03% | −23.49% |
| Keep the memory input in an integer register (early) | −12.73% | −24.34% | −23.83% |
| Pack both tests and combine their branches (combined) | +3.16% | −19.03% | −24.18% |

I selected the integer load. It won all 12 pairs and avoided a new vector dependency. The final build also uses that load for fused copies with a proven safe memory operand. It has its own DLL hash and an independent comparison with reduced HEX.

### Precision changes and fault recovery

The [guard probe](../crates/hex-rune/tests/x87-guards.c) retains the original 317,440 records. It adds 262,144 two-stage sequences with the same 256 operand pairs for each ordered pair of precision controls, four initial rounding modes and 16 MXCSR configurations. The second stage reverses the rounding direction and consumes the first stage's result after an SSE2 update. The [checker](../scripts/summarise-x87-guards.py) verifies each control word and compares the remaining 103 bytes between equivalent native records. On this Ryzen, PC=01 behaved like PC=11, including the popped payloads and sticky flags. That observation is specific to this CPU. Use `--legacy` to check archived revision 62 or 63 guard streams.

The [sum probe](../crates/hex-rune/tests/x87-sums.c) leaves 2 in ST(0) while a multiply feeds an add or subtraction. Its 393,216 records cover register and memory sources, signed zeros, NaN payloads, invalid products, subnormal inputs and independent x87 and SSE rounding. The [fault probe](../crates/hex-rune/tests/x87-sumfault.c) straddles a page boundary at the load or store. Its handler checks the faulting instruction, access type, address and carry, then changes the prior inputs. Repeating a completed multiply or add would change the answer. The [checker](../scripts/summarise-x87-sums.py) checks XMM1 against the product at a load fault and the final sum at a store fault, together with the live x87 image.

The [native Rust tests](../crates/hex-charm/src/v2/x87/tests.rs) now include PC=01 in the random arithmetic, remainder, scaling, extraction, repeated expression and exception mask sweeps. The three previously sampled precision encodings keep their original random sequences. The [host run](adaptive-x87/rev64/host.txt) passed 107 workspace tests, two ARM64 worker tests under QEMU, both Wine bridges and cache stress. OMEN recorded no mismatches over 172,284 case executions including repeats, with 554 decoded mnemonics. The code scan checked 55,331,204 generated instructions.

The [guard streams](adaptive-x87/rev64/guards.csv), [scalar results](adaptive-x87/rev64/sums.csv) and [load and store faults](adaptive-x87/rev64/sumfault.csv) agreed with native x86 under both Pixel translation modes and Wine under QEMU. That covers 579,584 guard observations, 393,216 multiply and sum records and 512 page faults per run. The [replay log](adaptive-x87/rev64/replay.txt) gives stream hashes for each mode. The [bit bounds](adaptive-x87/rev64/guard-proof.csv) were checked again using Z3.

The [file manifest](adaptive-x87/rev64/verified.csv) records 201 checked hashes across 16 physical runs with [loader evidence](adaptive-x87/rev64/loaders.txt). The Pixel also passed [subnormal cancellation](adaptive-x87/rev64/tiny.csv), [restored addresses](adaptive-x87/rev64/pointers.csv), [reduction recovery](adaptive-x87/rev64/recovery.txt) and all [17 cross-workload checksums](adaptive-x87/rev64/cross-check.txt) with both CRT settings. The [wider revision 63 regression suite](#revision-63-validation) is a separate record for the previous build.

### Revision 64 on the Pixel

The [release](adaptive-x87/rev64/hashes.txt) has SHA-256 `1df7ab9d25cbe2a2e207c3a9706e328a867f54fd5976eaf76903da369c03a248`. The comparison below uses reduced HEX from the base revision as the reference. The times are warm medians within each kernel. Each launch pair uses the same Win64 executable, with a fresh process for each DLL.

| Test | Kernels | Faster pairs | Reduced time divided by revision 64 time |
| --- | ---: | ---: | ---: |
| [Arithmetic](adaptive-x87/rev64/focused/launches.csv) | 14 | 112/112 | [1.047× to 2.764×](adaptive-x87/rev64/focused/summary.csv) |
| [Other expressions](adaptive-x87/rev64/variants/launches.csv) | 8 | 32/32 | [1.211× to 1.544×](adaptive-x87/rev64/variants/summary.csv) |
| [Indexed reductions](adaptive-x87/rev64/arrays/launches.csv) | 6 | 24/24 | [1.556× to 3.358×](adaptive-x87/rev64/arrays/summary.csv) |

The [three division chains](adaptive-x87/rev64/focused/summary.csv) ran 14.311×, 9.644× and 1.665× as fast as reduced HEX. In the [scalar register loops](adaptive-x87/rev64/scalar-add/summary.csv), ADDSS took 0.3666 ms against 0.3498 ms. The other three operations improved by factors of 1.048× to 1.073×.

The [pinned comparison](adaptive-x87/rev64/workloads/workloads.csv) used four alternating pairs per CPU and workload. All [72 launches](adaptive-x87/rev64/workloads/workloads.txt) returned the expected checksums. The runner recorded the [loaded DLLs](adaptive-x87/rev64/workloads/loaders.txt) and sampled the CPU mask of each launcher. It did not record every thread's placement.

| Median time change within pairs | CPU 0 | CPU 4 | CPU 6 |
| --- | ---: | ---: | ---: |
| Mixed x87 and SSE2 | −20.67% | −44.03% | −44.48% |
| Scalar matrix multiplication | +5.09% | +12.14% | +15.59% |
| Scalar N-body | +18.70% | +25.99% | +20.23% |

Revision 64 won all 12 mixed pairs and lost all 24 scalar pairs. The matrix overhead was smaller than the [19–51% measured with revision 63](#revision-63-pinned-workloads). N-body mostly passes register operands between instructions, so it rarely benefits from retaining a memory operand in an integer register.

### OpenTTD 16.0 with revision 64

The Pixel ran native ARM64, reduced HEX and revision 64 for 13 rounds. The [device hashes](adaptive-x87/rev64/openttd/device-hashes.txt) identify both DLLs, the executable and the starting save. All [78 canonical saves](adaptive-x87/rev64/openttd/balanced.jsonl) matched their respective 20-tick or 100,000-tick references. Both HEX builds had zero cache hits in their first short run. The [warm results](adaptive-x87/rev64/openttd/balanced.csv) exclude that round and use all six engine orders twice. Battery temperature readings ranged from 26.3 to 27.1 °C.

| Warm median | Native ARM64 | Reduced HEX | Revision 64 | Change from reduced | Faster rounds |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 ticks | 2.137 s | 2.693 s | 2.685 s | −0.31% | 7/12 |
| 100,000 ticks | 4.778 s | 7.076 s | 6.998 s | −1.10% | 8/12 |
| Long run minus short run | 2.608 s | 4.389 s | 4.321 s | −1.56% | 8/12 |

Subtracting the short run estimates the time spent advancing the simulation. The median percentage change within matched rounds was −1.11%. Revision 64 lost the first four warm comparisons on this measure and won the next eight. That clustering warrants another independent run before attributing a small difference to the translator.

## Revision 63 and restored x87 addresses

On the Ryzen, restoring a wide FX image with an unmasked pending exception and saving it again changed the upper 16 bits of the instruction and data addresses. For example, an instruction address ending in `7fff89abcdef` came back as `00007fff89abcdef`. Changing bit 47 gave `ffffffff89abcdef`, regardless of the top word in the input. These are saved fields. The test never accesses memory at either address.

Revision 62 retained all 64 input bits. The [negative control](adaptive-x87/rev63/before-pointers.csv) reproduced 262,654 mismatches on the Pixel and under Wine with QEMU. Of those, 262,270 followed FXRSTOR64. A further 128 followed each of three return paths. Only the top two bytes of each address in the first wide save differed. A test using only ordinary user addresses or only clear ES would miss this defect.

Revision 63 sign-extends each wide pointer on entry to the guest state, both in [translated FXRSTOR64](../crates/hex-charm/src/v2/x87/image.rs) and when [loading a context](../crates/hex-rune/src/context.rs). This leaves the supplied image intact and preserves the narrow selector layout. The [width](../crates/hex-state/src/lib.rs) describes the tested x87 profile. It does not constrain general guest memory addressing.

The [probe](../crates/hex-rune/tests/x87-pointers.c) crosses all 65,536 high words with the four combinations of bit 47 in the two addresses. The data address uses the complement of the instruction address high word. Another 256 cases for each of nine restore paths vary the stack position, flags, control word and metadata. The [checker](../scripts/summarise-x87-pointers.py) predicts 100 bytes per case across a wide save, a narrow save, FNSTENV and a final wide save after masking.

Both Pixel translation modes [matched all 264,448 records](adaptive-x87/rev63/pointers.csv), including 768 handler returns per run. The Win64 guest returned through the exception handler or resumed a copied context with RtlRestoreContext or NtContinue. Native Linux returned from a signal with the same header edit. This checks the resulting FPU state. It leaves native Windows exception dispatch unqualified. The [run records](adaptive-x87/rev63/pointer-checks.txt) distinguish the two DLLs.

### Packed decimal conversion

The [decimal probe](../crates/hex-rune/tests/x87-decimal.c) varies each input byte against three backgrounds, both signs and all 16 combinations of rounding and precision control, including the reserved precision encoding. The Ryzen interpreted nibbles A through F as values 10 through 15 at the corresponding decimal place and ignored the low seven bits of the sign byte. This is a hardware observation for malformed inputs.

A second sweep steps through 256 adjacent binary80 magnitudes around 10¹⁸, with both signs and independent masks for invalid operation and precision. The [integer model](../scripts/summarise-x87-decimal.py) rounds before testing the 18-digit limit. It checks the loaded binary80 value, both control and status words, the abridged tags and all ten destination bytes. An unmasked invalid operation leaves the original bytes and stack entry intact. An unmasked precision exception can leave a pending exception after the store and pop have completed.

The [two Pixel runs](adaptive-x87/rev63/decimal-checks.txt) each matched [278,528 native records](adaptive-x87/rev63/decimal.csv). These include 8,560 suppressed stores and 7,312 stores with precision pending. The probe covers conversion and status with a valid stack slot and writable memory. It does not establish the order of simultaneous memory and arithmetic faults.

### Revision 63 pinned workloads

The Pixel ran [72 launches](adaptive-x87/rev63/workloads/workloads.txt) with matching checksums. The runner checked the [DLL loaded](adaptive-x87/rev63/workloads/loaders.txt) and the CPU mask of the launcher after exec. Each workload ran four times per build on each selected CPU with alternating order. This does not track migration of every worker thread.

The [times](adaptive-x87/rev63/workloads/workloads.csv) are medians in milliseconds. The final column is the median percentage change calculated within each pair. Negative values mean the candidate took less time.

| CPU | Workload | Reduced | Revision 63 | Faster pairs | Paired change |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0 | Mixed x87 and SSE2 | 16.9360 | 13.3990 | 4/4 | −20.94% |
| 4 | Mixed x87 and SSE2 | 8.4075 | 4.7145 | 4/4 | −43.88% |
| 6 | Mixed x87 and SSE2 | 8.6475 | 4.6690 | 4/4 | −46.01% |
| 0 | Scalar N-body | 659.9715 | 781.4280 | 0/4 | 18.51% |
| 4 | Scalar N-body | 131.6740 | 165.3195 | 0/4 | 25.10% |
| 6 | Scalar N-body | 96.2365 | 115.3320 | 0/4 | 19.95% |
| 0 | Scalar matrix multiplication | 69.9885 | 83.5360 | 0/4 | 19.20% |
| 4 | Scalar matrix multiplication | 7.9800 | 11.9335 | 0/4 | 49.21% |
| 6 | Scalar matrix multiplication | 7.0730 | 10.6685 | 0/4 | 50.61% |

All 12 pairs favoured revision 63 in the mixed loop. All 24 scalar pairs favoured reduced HEX. The [experiment without scalar checks](#revision-62-and-the-mixed-x87-loop) showed why removing the guards would cost correctness.

### Revision 63 validation

The [host run](adaptive-x87/rev63/host.txt) passed 106 workspace tests, two ARM64 worker tests under QEMU, the Wine bridges and cache stress. OMEN compared the Ryzen with the translated workers in 171,708 case executions, including repeats under different compiler options. There were zero mismatches across 554 decoded mnemonics. The generated code check examined 55,283,372 instructions.

The [manifest](adaptive-x87/rev63/verified.csv) records 761 checked hashes from 44 physical runs, with [loader records](adaptive-x87/rev63/all-loaders.txt). The [two decimal runs](adaptive-x87/rev63/decimal-checks.txt), pinned workloads, revision 62 negative control and game comparison have separate records. The [Wine replay](adaptive-x87/rev63/replay.txt) passed 45 checks, including the [nine single-block comparisons](adaptive-x87/rev63/single-block.txt).

The Pixel [tag sweep](adaptive-x87/rev63/tags-rev63.csv) matched 2,097,152 native images. The [guard probe](adaptive-x87/rev63/guards.csv) matched 262,144 scalar records, 6,144 square expressions and 49,152 mixed sequences. [Range checks](adaptive-x87/rev63/range.csv) and [scalar cancellation](adaptive-x87/rev63/scalar-results.csv) passed with and without trace fusion. The [fixed-stack test](adaptive-x87/rev63/edits-fixed.csv) ran separately under Wine and QEMU.

The table compares warm elapsed times on the Pixel. The first three groups contain 28 x87 kernels. All matched native value bits and status. Reduced HEX differed on seven values and 18 status words. The separate legacy loop checks a final checksum.

| Pixel sample | Faster launch pairs | Reduced time divided by revision 63 time |
| --- | ---: | ---: |
| [Arithmetic](adaptive-x87/rev63/focused/launches.csv) | 109/112 | [1.041× to 2.756×](adaptive-x87/rev63/focused/summary.csv) |
| [Other expressions](adaptive-x87/rev63/variants/launches.csv) | 32/32 | [1.155× to 1.508×](adaptive-x87/rev63/variants/summary.csv) |
| [Indexed reductions](adaptive-x87/rev63/arrays/launches.csv) | 24/24 | [1.424× to 3.064×](adaptive-x87/rev63/arrays/summary.csv) |
| [Unpinned legacy loop](adaptive-x87/rev63/samples.txt) | 6/6 | [2.035×](adaptive-x87/rev63/summary.csv) |

The three slower arithmetic launches were subnormal53 in round one and add64 and inexact53 in round eight. The largest loss was add64 at 0.5650 ms against 0.5270 ms. The [pinned arithmetic medians](adaptive-x87/rev63/bound/affinity.csv) improved for each of 14 kernels on all three CPUs, with ratios from 1.138× to 3.285×. The unpinned legacy loop took 5.2065 ms against 10.5975 ms.

The [unsigned division chains](adaptive-x87/rev63/focused/summary.csv) ran 14.390×, 10.019× and 1.683× as fast as reduced HEX. The comparison builds differ for the other families. [MMX transfers](adaptive-x87/rev63/aliases/summary.csv) ran 1.147× to 5.411× as fast as revision 52. [MMX conversions](adaptive-x87/rev63/conversions/summary.csv) ran 7.108× to 12.238× as fast as the same release with the exact conversion helper forced.

[Exception handler returns and context restores](adaptive-x87/rev63/callbacks/summary.csv) ran 4.034× and 3.080× as fast as the revision 53 context recovery build. In the [scalar register loops](adaptive-x87/rev63/scalar-add/summary.csv) the candidate ran 1.145× to 1.380× as fast as reduced HEX. Of the [12 pinned scalar comparisons](adaptive-x87/rev63/scalar-bound/affinity.csv), 11 improved and ADDSS tied on CPU 6. The larger scalar workloads above show the cost of applying these guards across a whole loop. All 17 [cross-workload checksums](adaptive-x87/rev63/cross-check.txt) agreed across both CRT settings.

### OpenTTD 16.0 with revision 63

The Pixel 7 Pro ran native ARM64, reduced HEX and revision 63 on the same busy network for 13 rounds. All [78 canonical saves](adaptive-x87/rev63/openttd/balanced.jsonl) matched at their respective tick counts. The [device hashes](adaptive-x87/rev63/openttd/device-hashes.txt) identify the DLLs, game and fixture.

Both HEX builds started with zero cache hits on the first short run. The [warm medians](adaptive-x87/rev63/openttd/balanced.csv) exclude that first round. The remaining rounds use all six execution orders twice. Battery temperature readings ranged from 26.8 to 27.6 °C.

| Warm median | Native ARM64 | Reduced HEX | Revision 63 | Change from reduced | Faster rounds |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 ticks | 2.126 s | 2.681 s | 2.647 s | −1.25% | 5/12 |
| 100,000 ticks | 4.757 s | 7.042 s | 6.994 s | −0.69% | 7/12 |
| Long run minus short run | 2.610 s | 4.372 s | 4.368 s | −0.09% | 7/12 |

The long run minus the short run estimates time spent advancing the simulation. The difference between HEX medians was about four milliseconds. The median percentage change within matched rounds was −0.06%. These results are consistent with similar simulation speeds on this device. They do not establish a reliable improvement or a general guarantee of parity.

## Revision 62 and the mixed x87 loop

The [pinned comparison with revision 61](#pinned-workload-comparison) showed a slowdown on the Pixel's CPU 0. The guest loop adds two stack doubles, duplicates the sum, squares it, takes its square root and stores the result. It then reloads that value, performs an SSE2 addition and chooses the next input. Measuring the whole loop catches a cost that a pure x87 benchmark misses.

### Isolating the scalar checks

I built a disposable copy of the revision 61 range correction. I replaced the four guarded scalar add and subtract emissions with plain ARM arithmetic, leaving the x87 paths alone. The two [DLL hashes](adaptive-x87/rev62/diagnostic/hashes.txt) identify this experiment. In these diagnostic files alone the runner's `reduced` slot contains **guarded revision 61** and its `candidate` slot contains **the unsafe bypass**. Neither is the revision 62 result.

Each cell is the median percentage change in time after removing the checks, calculated within the four [launch pairs](adaptive-x87/rev62/diagnostic/workloads.txt) on that CPU. Each pair used the same executable, input and CRT setting. The [loader records](adaptive-x87/rev62/diagnostic/loaders.txt) identify the selected DLL.

| [Diagnostic workload](adaptive-x87/rev62/diagnostic/workloads.csv) | CPU 0 | CPU 4 | CPU 6 |
| --- | ---: | ---: | ---: |
| Mixed x87 and SSE2 | −8.04% | −1.91% | −1.77% |
| Scalar N-body | −22.03% | −21.02% | −17.85% |
| Scalar matrix multiplication | −24.91% | −41.92% | −41.47% |

All 72 launches returned the expected checksums. Yet a [Wine replay under QEMU](adaptive-x87/rev62/diagnostic/wine.txt) against the Ryzen on 49,152 edge cases gave [2,400 different result fields and 14,880 different MXCSR fields](adaptive-x87/rev62/diagnostic/tiny.csv). A record can differ in both fields. Removing the checks would reintroduce the [cancellation bug](#what-the-next-instruction-exposed).

### Computing both popped registers once

The [stack expression](../crates/hex-charm/src/v2/x87/window.rs) tests the environment before reading the second input. When all exceptions are masked and the other conditions hold, it can read the second operand before checking the first operand's magnitude. A fault on the second load still has the raw first operand and its own replay location. A miss on either value passes both captured operands to the general path.

Rotating a binary64 encoding by 32 moves its low fraction bits to the top. Subtracting the lower limit and combining the two unsigned differences with OR lets one branch check both positive inputs, the 32-exponent interval and the 21-bit significand limit. No floating-point arithmetic takes place before the checks succeed.

For a positive sum with at most 26 significant bits, its square needs at most 52 bits and its root is exactly that sum. Both popped physical slots must retain this same binary80 payload. After FSTP succeeds, HEX expands the sum once, writes both significands and stores the pair of identical adjusted exponents together. The multiplication-first variant keeps its previous store recovery protocol.

The [first guarded prototype](adaptive-x87/rev62/prototype/hashes.txt) combined the two scalar exponent tests before branching. With the square change in place it [won all 12 mixed-loop pairs](adaptive-x87/rev62/prototype/workloads.csv) against the reduced build. Both scalar workloads still lost every pair. The following version uses independent branches to shorten the dependency between a late operand and the arithmetic. The two builds have separate hashes and launch records.

### Scalar sums and differences

The [emitter](../crates/hex-charm/src/v2/x87/scalar.rs) checks whether the two highest exponent bits differ in each operand. An XOR with a one-bit shift exposes this in a single bit. Two independent tests let a late memory operand arrive separately. A self-operation needs only one test.

| Format | Accepted biased exponents | Minimum spacing in units of the least subnormal | Units in the smallest normal |
| --- | ---: | ---: | ---: |
| binary32 | 64–191 | 2⁶³ | 2²³ |
| binary64 | 512–1,535 | 2⁵¹¹ | 2⁵² |

Every admitted operand is an integer multiple of the minimum spacing. Cancellation can yield zero, but any non-zero difference is normal. Even adding the two largest admitted magnitudes stays finite. ARM therefore uses the guest rounding mode with no separate NaN repair or denormal handling on this path. A secondary check accepts either sign of zero alongside another zero or a value in the table. The hardware addition or subtraction then produces the required zero sign. On long traces a branch outside TBZ range goes straight to this secondary check.

Other inputs go to the integer helper with the original bits. If both operands are NaNs, SSE selects the destination payload and quiets it. Either signalling operand can raise invalid. The x87 payload selection rule remains separate. The helper preserves the live ARM condition flags and returns to the same upper-lane handling as the ordinary path.

The [local Z3 checks](../scripts/prove-x87-guards.py) cover the [bit tests and bounds](adaptive-x87/rev62/guard-proof.csv). The [branch test](../crates/hex-charm/src/v2/x87/tests.rs) checks the generated branch targets on both sides of the displacement limit. The [guest fixture](../crates/hex-rune/tests/x87-guards.c) checks all 128 destination bits, MXCSR and carry for register, memory, self and copy forms across the four operations. It also checks CW, SW, abridged tags, both ten-byte physical payloads and the stored double for square and root expressions. The runner rejects a Win64 fixture that fails to use the required stack-relative layout. This establishes eligibility without estimating a hit rate.

The mixed part of the fixture runs 49,152 two-stage sequences. Each first stage stores a square root, reloads it through SSE2, adds a step and saves the complete FXSAVE image. The second changes x87 precision and rounding, reuses the updated input and subtracts the step through SSE2. The [checker](../scripts/summarise-x87-guards.py) compares selected fields from both snapshots, including MXCSR, the full destination XMM register and the x87 fields above. It checks that sticky flags survive the second stage and that the final integer carry survives both.

### Revision 62 pinned workloads

The [comparison](adaptive-x87/rev62/workloads/workloads.csv) uses four alternating launch pairs per workload and CPU. The runner records the [loaded DLL](adaptive-x87/rev62/workloads/loaders.txt) and samples the launcher's allowed CPUs after exec. All [72 launches](adaptive-x87/rev62/workloads/workloads.txt) returned the expected checksums. This measures elapsed time on one Pixel 7 Pro with CRT intrinsics enabled. It does not establish where every worker thread ran.

The times below are medians in milliseconds. The last column is the median of the four percentage changes calculated **within pairs**. A negative change means that revision 62 took less time.

| CPU | Workload | Reduced | Revision 62 | Faster pairs | Paired change |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0 | Mixed x87 and SSE2 | 17.0320 | 13.4315 | 4/4 | −20.40% |
| 4 | Mixed x87 and SSE2 | 8.4185 | 4.7085 | 4/4 | −44.07% |
| 6 | Mixed x87 and SSE2 | 8.4845 | 4.7095 | 4/4 | −44.79% |
| 0 | Scalar N-body | 659.0790 | 782.5290 | 0/4 | +18.78% |
| 4 | Scalar N-body | 131.8540 | 166.9000 | 0/4 | +26.39% |
| 6 | Scalar N-body | 95.9800 | 115.3700 | 0/4 | +20.20% |
| 0 | Scalar matrix multiplication | 69.7400 | 83.5730 | 0/4 | +20.19% |
| 4 | Scalar matrix multiplication | 8.0245 | 11.9455 | 0/4 | +49.22% |
| 6 | Scalar matrix multiplication | 7.1425 | 10.6780 | 0/4 | +49.38% |

The CPU 0 mixed loop changed from four losses with the range correction to four wins. Scalar workloads remain slower on every measured core. The matrix loop has three MULSD and ADDSD pairs per iteration, each followed by an observable store. Sharing a guard across them would require proving that an earlier store cannot change a later operand and that a fault would preserve the completed stores. The current code makes neither assumption.

### Revision 62 validation

The [release DLL](adaptive-x87/rev62/hashes.txt) has SHA-256 `f3ef874d3540cd32856fbec4a1bd7935643355a88049251a5d5e2e2e22e1d8e8`. The [host run](adaptive-x87/rev62/host.txt) passed 106 workspace tests, two ARM64 worker tests under QEMU, both Wine bridges and the cache stress check. OMEN recorded no mismatches in 171,684 case executions across its configurations, covering 554 decoded mnemonics. The case count includes repetitions with different compiler options.

The [manifest](adaptive-x87/rev62/verified.csv) records 725 checked file hashes from 42 physical runs. The [loader records](adaptive-x87/rev62/all-loaders.txt) identify each run. The [Wine replay](adaptive-x87/rev62/replay.txt) passed 41 checks under QEMU, including the [single-block runs](adaptive-x87/rev62/single-block.txt). The pinned cross-workload launches and the three-engine game comparison have separate records.

The [guard test](adaptive-x87/rev62/guards.csv) matched native x86-64 for 262,144 scalar records, 6,144 square expressions and 49,152 mixed sequences on the Pixel. The [range checks](adaptive-x87/rev62/range.csv) and [cancellation checks](adaptive-x87/rev62/scalar-results.csv) also passed with and without trace fusion. The [tag sweep](adaptive-x87/rev62/tags-rev62.csv) found zero differences across 2,097,152 images. The [fixed-stack test](adaptive-x87/rev62/edits-fixed.csv) was a separate Wine run under QEMU.

All 28 dedicated x87 kernels matched native result bits and status. The reduced build differed on seven final values and 18 status words. The table compares warm medians within each kernel. The legacy workload checks its final checksum separately.

| Pixel sample | Faster launch pairs | Reduced time divided by revision 62 time |
| --- | ---: | ---: |
| [Arithmetic](adaptive-x87/rev62/focused/launches.csv) | 108/112 | [1.046× to 2.729×](adaptive-x87/rev62/focused/summary.csv) |
| [Other expressions](adaptive-x87/rev62/variants/launches.csv) | 32/32 | [1.301× to 1.639×](adaptive-x87/rev62/variants/summary.csv) |
| [Indexed reductions](adaptive-x87/rev62/arrays/launches.csv) | 24/24 | [1.495× to 3.180×](adaptive-x87/rev62/arrays/summary.csv) |
| [Unpinned legacy loop](adaptive-x87/rev62/samples.txt) | 6/6 | [1.712×](adaptive-x87/rev62/summary.csv) |

The four losses occurred in arithmetic round eight. The largest was inexact53 at 0.5589 ms against 0.5269 ms. The other three were tiny64, round24 and negative53. In the [separate pinned runs](adaptive-x87/rev62/bound/affinity.csv), the 14 arithmetic kernels all improved on each of the three CPUs, with ratios of 1.126× to 3.355×.

The [three unsigned division chains](adaptive-x87/rev62/focused/summary.csv) ran 14.162×, 9.658× and 1.659× as fast as reduced HEX. [MMX transfers](adaptive-x87/rev62/aliases/summary.csv) improved by 1.387× to 6.192× against revision 52. [MMX conversions](adaptive-x87/rev62/conversions/summary.csv) improved by 6.422× to 11.478× against the same DLL with the conversion helper forced. [Callback returns and context restores](adaptive-x87/rev62/callbacks/summary.csv) improved by 4.085× and 3.311× against the revision 53 context build. These baselines differ because reduced HEX cannot execute all of those tests.

The [short scalar chains](adaptive-x87/rev62/scalar-add/summary.csv) improved by 1.020× to 1.238× unpinned, with [11 wins in 16 launch pairs](adaptive-x87/rev62/scalar-add/launches.csv). Of [12 pinned medians](adaptive-x87/rev62/scalar-bound/affinity.csv), 11 improved and ADDSS on CPU 6 tied. These loops repeat one operation with a register input. They do not predict performance in the [larger workloads](#revision-62-pinned-workloads). All 17 [cross-workload checksums](adaptive-x87/rev62/cross-check.txt) agreed across both CRT settings.

### OpenTTD 16.0 with revision 62

The Pixel ran native ARM64, reduced HEX and revision 62 against the same busy network. All [78 canonical saves](adaptive-x87/rev62/openttd/balanced.jsonl) matched. The [device hashes](adaptive-x87/rev62/openttd/device-hashes.txt) identify the HEX binaries, executable and fixture.

The first short run on both HEX builds had zero cache hits. The [timings](adaptive-x87/rev62/openttd/balanced.csv) below exclude that first round. Each six-round block then used all six engine orders. Battery readings ranged from 26.7 to 27.6 °C.

| Warm median | Native ARM64 | Reduced HEX | Revision 62 | Change from reduced | Faster rounds |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 ticks | 2.242 s | 2.711 s | 2.631 s | −2.97% | 7/12 |
| 100,000 ticks | 4.748 s | 7.122 s | 7.010 s | −1.57% | 8/12 |
| Long run minus short run | 2.506 s | 4.389 s | 4.363 s | −0.59% | 5/12 |

Subtracting the short run from the long run estimates time spent advancing the simulation. The difference between the two medians favours revision 62 by 0.59%, but the median percentage change within matched rounds is **2.58% slower**. The two summaries answer different questions. Neither establishes a reliable improvement in gameplay speed on this sample.

## Remainder and scale exceptions

The [range correction](adaptive-x87/rev61-range/range-proof.txt) changes the binary80 helper. It leaves the emitted instructions and guest frame unchanged, so the original and corrected builds share GRIMOIRE code generation revision 61. Their DLL hashes differ.

The earlier remainder tests set all six exception masks. The [native test](../crates/hex-charm/src/v2/x87/tests.rs) now runs each combination of masks, all four rounding directions and all three supported precision settings. It uses 28 binary80 inputs and all ordered pairs for binary operations. FXSAVE captures the pending status and live registers before a waiting instruction can deliver a fault. The [1,827,840 comparisons](adaptive-x87/rev61-range/native-masks.csv) exposed 59,520 differences in the original build.

| Instruction | Cases | Original differences | Corrected differences |
| --- | ---: | ---: | ---: |
| FPREM | 602,112 | 10,368 | 0 |
| FPREM1 | 602,112 | 10,368 | 0 |
| FSCALE | 602,112 | 38,784 | 0 |
| FXTRACT | 21,504 | 0 | 0 |

**A zero quotient can still produce a range exception.** Divide the smallest negative binary80 subnormal by one, with the denormal operand exception masked and underflow unmasked. Both remainder instructions return the original value mathematically. The Ryzen signals underflow and writes an adjusted exponent even though the remainder is exact. HEX formerly returned the input bits without setting the pending exception. The [arithmetic helper](../crates/hex-charm/src/v2/x87/number.rs) now sends such results through the normal range check, including the case of an infinite divisor.

**One exponent adjustment has a limit.** For finite inputs, FSCALE adds the truncated scale factor to the normalised input exponent. With the relevant range exception unmasked, the Ryzen adds 24,576 on underflow or subtracts 24,576 on overflow. HEX formerly masked the result to 15 bits. If the adjusted biased exponent still falls outside 1 to 32,766, the Ryzen returns signed zero or signed infinity and sets precision as well as the range flag. Overflow also sets C1. A first fix used ordinary directed rounding at those limits and still failed 15,264 native comparisons. The final path handles both limits independently of rounding direction. Masked range exceptions continue to use the requested rounding mode.

For example, scaling one by 40,959 gives an adjusted biased exponent of 32,766. At 40,960 the Ryzen returns positive infinity. Scaling one by −40,958 gives an adjusted biased exponent of one, while −40,959 gives positive zero. The [standalone native sweep](../crates/hex-omen/scale-boundaries.c) checks each integer scale from −70,000 to 70,000 for seven values under four rounding directions. Its [140 transition rows](adaptive-x87/rev61-range/scale.csv) summarise 3,920,028 observations. This sweep checks the Ryzen model. The translated tests exercise selected boundaries.

**Condition codes also matter.** A [separate Win64 test](../crates/hex-rune/tests/x87-range.c) restores different initial condition bits and stack positions. It compares control, status, the physical occupancy bitmap and the first three ten-byte register payloads. For a NaN result or a suppressed denormal operation, FPREM and FPREM1 on this Ryzen clear C1 and C2 and retain C0 and C3. The [step helper](../crates/hex-charm/src/v2/x87/mod.rs) now preserves those bits even when the register update is suppressed. These processor-specific observations do not establish guarantees for other CPUs.

Under Wine, the [original DLL](adaptive-x87/rev61-range/before-range.csv) differed on 171,264 of 786,432 records, including 24,192 with different register bytes. The [corrected DLL](adaptive-x87/rev61-range/range.csv) matched all records under Wine and in both Pixel translation modes, including 290,784 with a pending exception. This matrix overlaps the native test and has different inputs. The counts should be reported separately.

The [delayed exception test](../crates/hex-rune/tests/x87-pending.c) then executes FWAIT after two tiny remainders and two extreme scales. With the old DLL it stopped on the first new case after 23 earlier exceptions. The new build delivers [all 27 exceptions](adaptive-x87/rev61-range/pending-device.txt), including the correct instruction pointer, opcode, data pointer, status and register result. The Win64 handler checks the exception code and resumes at a non-waiting clear.

## Range correction on the Pixel 7 Pro

The [corrected DLL](adaptive-x87/rev61-range/hashes.txt) has SHA-256 `b3d27769edb5ccaddad9e3a33670091e0451b198e5823c465a49465364da655c`. The [host tests](adaptive-x87/rev61-range/host.txt) passed 105 workspace tests, two AArch64 tests under QEMU, both Wine bridges and cache stress. OMEN matched native execution on 171,684 cases including repeats across configurations. The instruction checker accepted 55,293,151 generated instructions. The trace-enabled bridge initially failed its old count check after delivering 27 exceptions. Updating the expected count from 23 to 27 and rerunning both bridges confirmed the result.

The [Wine replay](adaptive-x87/rev61-range/replay.txt) passed 39 checks. The [manifest](adaptive-x87/rev61-range/verified.csv) records 689 file hashes checked across [40 physical runs](adaptive-x87/rev61-range/all-loaders.txt), including the [single-block tests](adaptive-x87/rev61-range/single-block.txt). The Pixel matched all [458,752 control records](adaptive-x87/rev61-range/control.csv), [245,760 arithmetic exceptions and masked controls](adaptive-x87/rev61-range/exceptions.csv), [23,936 context edits](adaptive-x87/rev61-range/edits.csv), [2,097,152 tag images](adaptive-x87/rev61-range/tags-rev61.csv), [199,296 MMX conversions](adaptive-x87/rev61-range/convert.csv) and [49,152 scalar SSE cases](adaptive-x87/rev61-range/scalar-results.csv).

The Pixel 7 Pro ran Android 17 over USB. These comparisons use the reduced DLL from the base commit and alternate the launch order. The ratios compare warm medians. The legacy loop checks a checksum separately from the 28 kernels that compare result bits and status.

| Workload | Faster launch pairs | Reduced time divided by adaptive time |
| --- | ---: | ---: |
| [Legacy loop](adaptive-x87/rev61-range/samples.txt) | 6/6 | [1.649×](adaptive-x87/rev61-range/summary.csv) |
| [Fourteen arithmetic loops](adaptive-x87/rev61-range/focused/launches.csv) | 111/112 | [1.049× to 2.753×](adaptive-x87/rev61-range/focused/summary.csv) |
| [Eight other expressions](adaptive-x87/rev61-range/variants/launches.csv) | 32/32 | [1.152× to 1.518×](adaptive-x87/rev61-range/variants/summary.csv) |
| [Six indexed reductions](adaptive-x87/rev61-range/arrays/launches.csv) | 24/24 | [1.363× to 2.997×](adaptive-x87/rev61-range/arrays/summary.csv) |

The exception was the seventh wide53 pair at 0.5492 ms against 0.5276 ms. Its pooled median was 0.4998 ms against 0.5274 ms. All 42 arithmetic medians improved on [three pinned cores](adaptive-x87/rev61-range/bound/affinity.csv). The control-word switching test took 0.518 ms against 0.786 ms and corrected both value and status.

A [shorter run](adaptive-x87/rev61-range/summary.csv) repeats the 14 arithmetic kernels with two pairs. In that run round24 took 0.5312 ms against 0.5271 ms, a 0.78% slowdown. Its eight-pair result above used 40 warm samples per engine and took 0.4998 ms against 0.5270 ms. The narrowest timing differences vary between launches.

The [division chains](adaptive-x87/rev61-range/focused/summary.csv) ran 14.254×, 9.749× and 1.681× as fast as reduced HEX. The [MMX transfers](adaptive-x87/rev61-range/aliases/summary.csv) use revision 52 as their baseline. The [five MMX conversion kernels](adaptive-x87/rev61-range/conversions/summary.csv) ran 6.211× to 10.578× as fast as the [exact fallback in the same DLL](#mmx-conversion-timing). Reduced HEX cannot execute these conversions.

The [scalar SSE loops](adaptive-x87/rev61-range/scalar-add/summary.csv) ran 1.019× to 1.150× as fast unpinned. In the [pinned runs](adaptive-x87/rev61-range/scalar-bound/affinity.csv), ADDSS on CPU 4 took 0.3353 ms against 0.3074 ms, 9.09% longer. The original revision 61 had nearly identical medians on that CPU. The [17-workload checksums](adaptive-x87/rev61-range/cross-check.txt) matched with CRT intrinsics both on and off.

### Pinned workload comparison

The [pinned runs](adaptive-x87/rev61-range/workloads/workloads.txt) use the same [TRIWIZARD workload executable](adaptive-x87/rev61-range/workloads/hashes.txt) as the checksum comparison. Each workload runs once per process with CRT intrinsics enabled. The runner alternates the order of the two engines over four pairs per workload and core. It samples the launcher's main thread CPU mask after exec and rejects a missing or changed mask. All 72 runs used the [expected DLL](adaptive-x87/rev61-range/workloads/loaders.txt) and reproduced the expected checksum. This checks workload output only. The x87 kernel comparisons above check individual results and status.

The table shows the percentage change in [median time](adaptive-x87/rev61-range/workloads/workloads.csv) from reduced to adaptive HEX. Positive values indicate a slowdown. The CSV also reports the median of the four individual pair changes. The CPU mask does not lock frequency.

| Workload | CPU 0 | CPU 4 | CPU 6 | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| Legacy x87 loop | +4.25% | −35.40% | −39.57% | 8/12 |
| Single-precision N-body | +27.36% | +27.50% | +20.71% | 0/12 |
| Double-precision matrix multiplication | +32.78% | +74.76% | +68.35% | 0/12 |

On CPU 0 the legacy workload took 17.571 ms against 16.855 ms and lost all four pairs. Its loop at `0x140003160` loads two doubles, adds them, squares the sum, takes its square root and stores the result. It then reloads the stored value and executes ADDSD at `0x14000317e` before selecting the next input. The matrix loop includes MULSD followed by ADDSD with a memory source. N-body combines MULSS with ADDSS and SUBSS. All three workloads therefore exercise the [scalar guards](../crates/hex-charm/src/v2/x87/scalar.rs). These measurements compare the complete builds. The [subsequent experiment](#isolating-the-scalar-checks) holds the x87 translation fixed and measures the cost of bypassing the guards.

### OpenTTD 16.0 with the range correction

All three [engines](adaptive-x87/rev61-range/openttd/device-hashes.txt) produced identical [canonical saves](adaptive-x87/rev61-range/openttd/balanced.jsonl) at each tick count. These [timings](adaptive-x87/rev61-range/openttd/balanced.csv) exclude the first round. Rounds 2–13 used all six engine orders twice. Battery readings ranged from 27.1 to 27.8 °C.

| Engine | 20 ticks, s | 100,000 ticks, s | Long minus short, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 2.146 | 4.717 | 2.562 | 39,031 |
| Reduced | 2.659 | 7.045 | 4.359 | 22,939 |
| Adaptive | 2.706 | 6.965 | 4.269 | 23,423 |

Adaptive HEX ran the longer test faster in 10 of 12 warmed comparisons. Its median was 1.14% lower. The median within-round change was −0.81%. At 20 ticks the adaptive build won three comparisons and took 1.76% longer by median time. Subtracting each short run from its matching long run gives a 2.06% lower median for the remaining 99,980 ticks. The slower short runs favour the adaptive build in that subtraction.

The [original revision 61 comparison](#openttd-160-on-the-pixel-with-revision-61) split the long runs evenly. Both builds are close to the reduced implementation in this game. These runs cannot attribute the change between measurements to the range correction.

## Revision 61 and MMX floating-point conversions

The [standalone probe](adaptive-x87/rev61/convert-proof.txt) stops with exit code 29 on `0f 2a d5` in both the reduced build and the revision 56 follow-up. Revision 61 executes the same Win64 binary successfully. Supporting these conversions involves two different floating-point environments. The x87 stack owns the MMX registers, while MXCSR controls conversion rounding and exception delivery.

The instruction descriptions give a general transition rule for [CVTPI2PS](https://www.felixcloutier.com/x86/cvtpi2ps) and distinguish the two operand forms for [CVTPI2PD](https://www.felixcloutier.com/x86/cvtpi2pd). On the Ryzen, **both** memory-source forms left the x87 stack alone and ignored a pending x87 exception. Both register forms waited and entered MMX mode. All four conversions to an MMX destination waited even with a memory source. A pending x87 exception then took priority over an inaccessible address.

The [emitter](../crates/hex-charm/src/v2/x87/mmx/convert.rs) captures the input once before committing the transition. A 128-bit memory source requires 16-byte alignment. The helper reuses the captured bits on a guard miss.

* Signed 32-bit integers fit exactly in doubles. For singles, ARM64 SCVTF uses the guest rounding direction with precision exceptions masked. The upper 64 bits of the XMM destination survive.
* For CVTPS2PI, CVTPD2PI, CVTTPS2PI and CVTTPD2PI the hardware path requires both invalid and precision exceptions masked and two normal values of magnitude below 2³⁰. The rounded forms use FRINTX before FCVTZS. Truncation uses FCVTZS directly. The double forms narrow the two integer results afterwards.
* The fallback evaluates each lane independently with HEX's binary80 routines. It applies denormals-are-zero (DAZ) independently of flush-to-zero (FTZ). A masked invalid conversion produces `80000000` in the affected lane. Only exceptions raised by this instruction can trigger a trap. An unmasked invalid operation takes priority over new precision loss. An unmasked SIMD exception exposes the MMX transition before the destination is written.

The [conversion fixture](../crates/hex-rune/tests/x87-convert.c) runs a 32 by 32 grid of lane values under four rounding modes and every DAZ and FTZ combination. Another seven groups of 32 cases per operand form cover exceptions and memory access. It records the x87 environment, all 80 register bytes, XMM2, MXCSR and selected fields at the faulting instruction before the handler skips it. The [199,296 records](adaptive-x87/rev61/convert.csv) include 640 pending divide-by-zero exceptions, 152 SIMD invalid operations, 492 inexact results that trapped and 320 access violations. Both Pixel modes and Wine under QEMU matched native x86-64 Linux. The handlers differ between Linux and Win64.

### What the next instruction exposed

The isolated conversions passed in revision 57. Clearing XMM2 with PXOR, converting the integers 3 and 7 to doubles and adding zero to the low double then lost the 7. The translator still assumed the upper lane was zero. [Five short sequences](adaptive-x87/rev61/chains.csv) reproduced this with both source forms and a raw MOVQ2DQ transfer. Revision 58 updates the translator's register tracking after an x87 or MMX instruction. OMEN now includes the five sequences and 864 further conversion cases per configuration.

One of those sequences exposed a second problem. The integer bit pattern 3 represents a subnormal single. ADDSS lost the denormal status flag. [Eight checks](adaptive-x87/rev61/denorm.csv) isolated the arithmetic by repeating the test with MOVQ. ARM's flush control combines behaviours that MXCSR can select independently. With gradual underflow, ARM arithmetic also missed the input flag.

The [scalar guard](../crates/hex-charm/src/v2/x87/scalar.rs) checks the two raw magnitudes without disturbing the guest carry flag. Revision 59 still produced [128 incorrect status words](adaptive-x87/rev61/tiny.csv) because a later NaN check could set a denormal flag after the helper had finished. Revision 60 skipped that redundant check and passed the original grid of 16,384 cases.

**Cancellation reaches further than the smallest normal binade.** In [case 18,437](adaptive-x87/rev61/cancellation.txt) two normal single-precision values with encodings `01000001` and `01000002` have opposite signs. Their sum is negative two in units of the least subnormal. With FTZ enabled the Ryzen returned negative zero with MXCSR `9fb4`. Revision 60 returned the same bits with `9f94`, missing the precision flag. Sweeping adjacent values within and across the first 64 normal binades exposed [9,344 missing flags](adaptive-x87/rev61/cancellation.csv) in 32,768 additional cases. Every mismatch required FTZ.

For biased exponent *e* the spacing is 2^(*e* − 1) in units of the least subnormal. At *e* ≥ 24 for single precision or *e* ≥ 53 for double precision, the spacing is at least the smallest normal number and is a power-of-two multiple of it. If both finite operands lie on that grid, their exact sum or difference cannot be subnormal. Revision 61 uses conservative thresholds of 32 and 64 so each test fits a single bit-field extraction after subtracting one from the raw encoding. That subtraction keeps both signs of zero on the fast path when the other operand is safe. The helper handles tiny inputs and cancellation, including the separate effects of DAZ and FTZ.

The [scalar test](../crates/hex-rune/tests/x87-tiny.c) checks XMM bits, MXCSR and carry. The [integer spacing model](../scripts/summarise-x87-tiny.py) predicts the new cases independently of the floating-point evaluator. All [49,152 masked cases](adaptive-x87/rev61/scalar-results.csv) matched the Ryzen under Wine and on the Pixel. The [single-block run](adaptive-x87/rev61/single-block.txt) repeats the test without trace fusion.

## Revision 61 on the Pixel 7 Pro

The [release DLL](adaptive-x87/rev61/hashes.txt) has SHA-256 `b8ce62e7b77d5a5537b984c31bf0f4b93d2a8d980e60704a53766ab79d4a7b53`. The [host run](adaptive-x87/rev61/host.txt) passed 104 workspace tests, two AArch64 tests under QEMU, both Wine bridges and cache stress. OMEN found no mismatches in 171,684 case executions against native x86-64, including repeats across configurations. The instruction checker validated 55,293,151 generated instructions.

The [Wine replay](adaptive-x87/rev61/replay.txt) passed all 37 checks. The [manifest](adaptive-x87/rev61/verified.csv) records 653 verified file hashes across [38 physical runs](adaptive-x87/rev61/all-loaders.txt). The Pixel matched native x86-64 on [458,752 control records](adaptive-x87/rev61/control.csv), [245,760 exception cases](adaptive-x87/rev61/exceptions.csv), [23,936 edited contexts](adaptive-x87/rev61/edits.csv) and [2,097,152 legacy tag images](adaptive-x87/rev61/tags-rev61.csv). Both translation modes passed the context tests and a separate [fixed stack pointer test](adaptive-x87/rev61/edits-fixed.csv) passed under Wine.

The [callback test](adaptive-x87/rev61/callbacks/summary.csv) compares with revision 53's context recovery build. Across 256 faults, ordinary returns took 8.822 ms against 33.744 ms. RtlRestoreContext took 8.619 ms against 26.679 ms. These timings include earlier dispatcher changes.

### x87 and division timing

The Pixel 7 Pro ran Android 17 over USB. Each launch pair runs both DLLs, alternating which runs first. The ratios compare warm medians. The legacy loop checks a checksum. Each individual x87 kernel checks both its numerical result and status.

| Workload | Faster launch pairs | Reduced time divided by adaptive time |
| --- | ---: | ---: |
| [Legacy loop](adaptive-x87/rev61/samples.txt) | 6/6 | [1.594×](adaptive-x87/rev61/summary.csv) |
| [Fourteen arithmetic loops](adaptive-x87/rev61/focused/launches.csv) | 111/112 | [1.044× to 2.761×](adaptive-x87/rev61/focused/summary.csv) |
| [Eight other expressions](adaptive-x87/rev61/variants/launches.csv) | 32/32 | [1.121× to 1.472×](adaptive-x87/rev61/variants/summary.csv) |
| [Six indexed reductions](adaptive-x87/rev61/arrays/launches.csv) | 24/24 | [1.491× to 3.146×](adaptive-x87/rev61/arrays/summary.csv) |

In 167 of 168 comparisons the individual kernel finished sooner with adaptive precision. One round24 launch took 0.5366 ms against 0.5359 ms. One multiply53 pair differed by only 0.0001 ms, effectively a tie. The control-word switching kernel took 0.521 ms against 0.767 ms and corrected both fields. All 42 arithmetic medians improved on [three pinned cores](adaptive-x87/rev61/bound/affinity.csv).

The three [unsigned division chains](adaptive-x87/rev61/focused/summary.csv) ran 14.257×, 9.643× and 1.675× as fast as the reduced build. The [MMX transfer comparison](adaptive-x87/rev61/aliases/summary.csv) uses revision 52 as its baseline. Indexed transfers ran 5.830× as fast, MMX and XMM transfers 6.197× and EMMS followed by a load 1.378×.

### MMX conversion timing

The [conversion benchmark](../crates/hex-rune/tests/x87-conversion-cost.c) compares two paths in the **same DLL** because the reduced build cannot execute the instructions. The data are identical. Clearing the invalid mask selects the helper for finite fractional inputs. The exact round trip also clears the precision mask. Each kernel runs 65,536 iterations and checks its final MXCSR and result against native execution. Four alternating pairs provide 20 warm samples per path and kernel.

| Conversion | Helper, ms | Guarded, ms | Helper time divided by guarded time |
| --- | ---: | ---: | ---: |
| Integer to single and back | 8.097 | 0.698 | 11.601× |
| Rounded singles and sum | 4.645 | 0.587 | 7.912× |
| Rounded doubles and sum | 4.578 | 0.622 | 7.355× |
| Truncated singles and sum | 4.173 | 0.602 | 6.928× |
| Truncated doubles and sum | 4.117 | 0.583 | 7.066× |

The [warm medians](adaptive-x87/rev61/conversions/summary.csv) and [all 20 launch pairs](adaptive-x87/rev61/conversions/launches.csv) favoured the guarded path.

### Cost of checking scalar SSE inputs

The [scalar loops](../crates/hex-rune/tests/x87-scalar-add.c) use a dependency chain of 131,072 normal additions or subtractions. The new guard always admits the hardware path. Both DLLs produced the same bits and MXCSR as the Ryzen. The [unpinned runs](adaptive-x87/rev61/scalar-add/summary.csv) used four launch pairs. The [pinned runs](adaptive-x87/rev61/scalar-bound/affinity.csv) used two pairs per CPU with [observed affinity masks](adaptive-x87/rev61/scalar-bound/masks.txt). Each table entry is the reduced median divided by the adaptive median. A ratio below one is a slowdown.

| Instruction | Unpinned | CPU 0 | CPU 4 | CPU 6 |
| --- | ---: | ---: | ---: | ---: |
| ADDSS | 0.953 | 1.032 | 0.917 | 1.000 |
| SUBSS | 1.045 | 1.011 | 1.000 | 1.200 |
| ADDSD | 1.036 | 0.985 | 1.000 | 1.200 |
| SUBSD | 1.089 | 1.017 | 1.000 | 1.200 |

Only [seven of 16 unpinned launch pairs](adaptive-x87/rev61/scalar-add/launches.csv) favoured the candidate. ADDSS took 4.92% longer unpinned and 9.09% longer on CPU 4. ADDSD took 1.47% longer on CPU 0. These results include translation and loop effects from all changes since the reduced build. The [wider checksums](adaptive-x87/rev61/cross-check.txt) agreed for all 17 workloads with both CRT settings. Scalar N-body and matrix multiplication took longer on both single launches. The checksum run lacks repeated timing samples to estimate their sustained cost.

### OpenTTD 16.0 on the Pixel with revision 61

The [three engines](adaptive-x87/rev61/openttd/device-hashes.txt) produced identical [canonical saves](adaptive-x87/rev61/openttd/balanced.jsonl) at each tick count across all 78 runs. The [medians](adaptive-x87/rev61/openttd/balanced.csv) exclude the first round. Rounds 2–13 used all six engine orders twice. Battery readings ranged from 27.2 to 27.9 °C.

| Engine | 20 ticks, s | 100,000 ticks, s | Long minus short, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 2.113 | 4.776 | 2.650 | 37,736 |
| Reduced | 2.653 | 6.926 | 4.265 | 23,443 |
| Adaptive | 2.645 | 6.929 | 4.334 | 23,071 |

The adaptive build took 0.33% less time for 20 ticks and 0.04% more for 100,000 ticks. Each HEX build won six of the 12 warmed comparisons at each length. The difference between long-run medians was 2.68 ms in nearly seven seconds. Subtracting each short run from the corresponding long run gave a 1.61% higher median for the adaptive build. That estimate assumes the short run captures the cost of starting the longer run. Taking the median of the within-round percentage differences instead gives 0.17% more time for this interval.

The two revision 56 measurements found 2.05% and 1.03% lower long-run medians respectively. The current comparison supports similar elapsed time on this handset. It cannot establish an application speed-up, attribute the difference to a particular instruction family or establish performance on other games.

## Revision 56 and ordinary exception records

The follow-up build changes the dispatcher and tests. Generated instructions and the frame layout are unchanged, so both builds use code generation revision 56. The [original build](adaptive-x87/rev56/hashes.txt) and [follow-up](adaptive-x87/rev56-record/hashes.txt) have different DLL hashes.

An exception handler can pass the original exception record as the second argument to RtlRestoreContext. The initial build only preserved the caller's x87 image when that argument was null. In [a controlled comparison](adaptive-x87/rev56-record/records.csv), the same 192 direct and copied contexts resumed with a fixed stack pointer. All 192 null-record cases matched the Ryzen. Passing the original access-violation record lost the five header bytes in every case, while the register payloads matched. In the extended 384-image test with nested faults and stack adjustments, Wine stopped with a nested exception on its signal stack. Only 341 complete images were available for comparison. The follow-up completed both tests with the [same executables](adaptive-x87/rev56-record/records.txt) and matched every image.

[Microsoft documents two special cases](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlrestorecontext). A long jump can restore registers from a jump buffer, and an unwind consolidation callback can select a new instruction pointer. The [continuation check](../crates/hex-rune/src/continuation.rs) reads just the four-byte exception code through the existing checked memory reader. It declines to capture an image for either special code or an unreadable record. Ordinary records use the same frame ownership and destination checks as null records. This leaves the special cases with Wine. Only the selection rule for those cases has a unit test.

The [fixture](../crates/hex-rune/tests/x87-edit.c) now appends 4,576 images to the previous 19,360. They cover direct restores, independent copies, nested restores, a divide-by-zero retry at FWAIT and all 4,096 combinations of exception masks and flags. Both Pixel runs matched [all 23,936 images](adaptive-x87/rev56-record/edits.csv) with trace fusion enabled and disabled. The Ryzen supplies the x87 reference via Linux signal returns. Win64 exception dispatch is exercised under Wine.

## Revision 56 follow-up on the Pixel 7 Pro

The [follow-up DLL](adaptive-x87/rev56-record/hashes.txt) has SHA-256 `558bd98399be5cae01bc5628e7af6d46787fb4a8d934f7d3dfe7fe7cb0fa0ebb`. These results compare it against the reduced build from the base commit on the same Pixel 7 Pro running Android 17 over USB. Each pair launches both builds. Their order alternates between pairs. The last column compares warm medians.

| Workload | Faster launch pairs | Reduced time divided by adaptive time |
| --- | ---: | ---: |
| [Legacy loop](adaptive-x87/rev56-record/samples.txt) | 6/6 | [1.394×](adaptive-x87/rev56-record/summary.csv) |
| [Fourteen arithmetic loops](adaptive-x87/rev56-record/focused/launches.csv) | 112/112 | [1.044× to 2.758×](adaptive-x87/rev56-record/focused/summary.csv) |
| [Eight other expressions](adaptive-x87/rev56-record/variants/launches.csv) | 32/32 | [1.227× to 1.657×](adaptive-x87/rev56-record/variants/summary.csv) |
| [Six indexed reductions](adaptive-x87/rev56-record/arrays/launches.csv) | 24/24 | [1.622× to 3.535×](adaptive-x87/rev56-record/arrays/summary.csv) |

The legacy loop checks a checksum. The 28 individual kernels check both numerical results and x87 status. Ten already matched both on the reduced build. The adaptive build corrected the status alone on eleven and both fields on seven. The [precision switching loop](adaptive-x87/rev56-record/variants/samples.txt) took 0.479 ms against 0.793 ms and corrected both fields. All 42 [arithmetic medians on three pinned cores](adaptive-x87/rev56-record/bound/affinity.csv) improved. The initial revision 56 build lost two of the 168 unpinned pairs, so the narrowest wins are sensitive to run variation.

Three [unsigned division chains](adaptive-x87/rev56-record/focused/summary.csv) ran 14.247×, 9.597× and 1.654× as fast as the reduced build. The [MMX tests](adaptive-x87/rev56-record/aliases/summary.csv) compare against revision 52. Indexed transfers ran 5.573× as fast, MMX and XMM transfers 6.069× and EMMS followed by a load 1.295×.

The [host run](adaptive-x87/rev56-record/host.txt) passed 103 workspace tests, two AArch64 tests under QEMU, both Wine bridges and cache stress. OMEN reported no differences in 169,077 case executions against native x86, including repeats across configurations. The instruction checker validated 54,354,445 generated instructions. The [additional Wine comparisons](adaptive-x87/rev56-record/records.txt) matched the full 23,936-image stream with profiling enabled, the inline branch cache disabled and guest RSP held fixed in separate runs.

All 30 [release replay checks](adaptive-x87/rev56-record/replay.txt) passed. The [manifest](adaptive-x87/rev56-record/verified.csv) records 535 verified file hashes from [31 physical runs](adaptive-x87/rev56-record/all-loaders.txt). The Pixel matched the Ryzen on [458,752 control records](adaptive-x87/rev56-record/control.csv), [245,760 exception cases](adaptive-x87/rev56-record/exceptions.csv) and [2,097,152 legacy tag images](adaptive-x87/rev56-record/tags-rev56.csv). The [17 wider workload checksums](adaptive-x87/rev56-record/cross-check.txt) agreed across both DLLs and both CRT settings.

The [callback benchmark](adaptive-x87/rev56-record/callbacks/summary.csv) compares with the revision 53 context recovery build. For 256 faults, normal returns took 9.163 ms against 34.184 ms. RtlRestoreContext took 8.697 ms against 26.531 ms. The follow-up won [all eight launch pairs](adaptive-x87/rev56-record/callbacks/launches.csv). These measurements include earlier dispatcher improvements and cover neither queued APCs nor non-null exception records.

### OpenTTD 16.0 with the revision 56 follow-up

The [three engines](adaptive-x87/rev56-record/openttd/device-hashes.txt) produced identical [canonical saves](adaptive-x87/rev56-record/openttd/balanced.jsonl) at each tick count across all 78 runs. The [medians](adaptive-x87/rev56-record/openttd/balanced.csv) exclude the first round. Rounds 2–13 ran all six engine orders twice. Battery readings ranged from 27.8 to 28.3 °C.

| Engine | 20 ticks, s | 100,000 ticks, s | Long minus short, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 2.217 | 4.767 | 2.567 | 38,955 |
| Reduced | 2.655 | 7.064 | 4.421 | 22,616 |
| Adaptive | 2.704 | 6.991 | 4.332 | 23,080 |

The adaptive build took 1.03% less time end to end and won eight of twelve warmed comparisons. The median reduction within rounds was 1.42%. The short-run median rose by 1.82%, with six wins each. Subtracting the short time from the long time in each pair gave a 2.01% lower median for the remaining 99,980 ticks. That estimate favoured the adaptive build in nine rounds, with a median reduction of 1.67% within rounds.

The [initial build](#openttd-160-on-the-pixel-with-revision-56) also finished the long run sooner, by 2.05%. Earlier revisions moved in both directions. The results support similar performance on this game and handset. They do not isolate the cost of x87 or establish a repeatable improvement across games.

## Revision 56 and queued callbacks

Setting the alert argument on NtContinue does not by itself test delivery of a user asynchronous procedure call (APC). The [expanded fixture](../crates/hex-rune/tests/x87-edit.c) queues work on the current thread before the handler requests continuation. An APC can run before the requested guest instruction. The callback checks the argument and order, may itself fault and leaves π live on its own x87 stack. The interrupted code must receive its own edited registers. In the deferred case the handler requests a non-alerting return and the program verifies that the APC runs only at a subsequent alertable wait.

The [same Win64 executable](adaptive-x87/rev56/apc.txt) ran under both release DLLs in Wine and QEMU with guest RSP held fixed. The [Linux signal-frame reference](../crates/hex-rune/tests/x87-edit.c) supplies the hardware x87 results on a Ryzen 9 3900X. It uses nested signals for the inner faults. Only the Win64 side tests APC delivery. The [checker](../scripts/summarise-x87-edits.py) also constructs the expected control word, status, occupancy and all 80 register bytes independently of the CPU output.

| Case | Records | [Revision 55 header differences](adaptive-x87/rev56/edits-rev55-fixed.csv) | Revision 55 payload differences | [Revision 56 differences](adaptive-x87/rev56/edits-rev56-fixed.csv) |
| --- | ---: | ---: | ---: | ---: |
| Earlier handler tests | 14,112 | 0 | 0 | 0 |
| Direct, copied and three queued callbacks | 288 | 288 | 0 | 0 |
| Deferred to the next alertable wait | 96 | 0 | 0 | 0 |
| Nested fault with normal return or rejected request | 384 | 192 | 0 | 0 |
| Nested continuation with or without another APC | 384 | 288 | 192 | 0 |
| All exception masks and flags | 4,096 | 4,096 | 0 | 0 |

Two failures interacted. First, entering the APC consumed the only saved image. Wine could retain the payloads while dropping the control word, status and tags on the eventual resume. [RUNE](../crates/hex-rune/src/context.rs) now keeps a chain of outstanding requests per thread. The emulator frame that issued each request owns it. Deeper frames can run and issue their own requests. A rejected request returns to its owner and discards that image. A non-local return retires all abandoned requests. Only the innermost one can supply a missing header, and only when the destination RIP and RSP both match.

Second, the APC and the suspended handler can use different guest stacks. Comparing guest stack addresses could unwind past the interrupted APC. An exact comparison with the original RSP also fails when the handler changes RSP. For an explicit continuation inside a verified fault callback, the [dispatcher](../crates/hex-rune/src/dispatch.rs) records the requested RSP and RIP in two new private link words. On an exact match, the [trampoline](../crates/hex-rune/asm/trampolines.S) follows the existing parent link to the interrupted frame. It clears the marker on normal return and frame reuse. These 16 additional bytes sit outside the shared 832-byte GuestState.

The default fixture moves RSP down 16 bytes, leaves it alone or moves it up 16 bytes. Resumed code measures the actual displacement and restores the original stack pointer before storing the result. The [19,360 images](adaptive-x87/rev56/edits.csv) include 5,248 additional records and exercise 5,152 APC deliveries per Win64 run. Both [physical runs](adaptive-x87/rev56/single-block.txt) on the Pixel matched the Ryzen, with trace fusion enabled and disabled. This specifically tests callbacks delivered during a continuation and an alertable wait. It does not establish arbitrary asynchronous interruption at every translated instruction.

## Revision 56 on the Pixel 7 Pro

The [release DLL](adaptive-x87/rev56/hashes.txt) has SHA-256 `e97487c6d710d9c980d87e31374074042b54f5b7181c3fd9e4aa1d6bd47bb82d`. The table compares it with the reduced build from the base commit on the same USB handset. Each pair launches both builds and their order alternates. The last column gives ratios of warm medians.

| Workload | Faster launch pairs | Reduced time divided by adaptive time |
| --- | ---: | ---: |
| [Legacy loop](adaptive-x87/rev56/samples.txt) | 6/6 | [1.423×](adaptive-x87/rev56/summary.csv) |
| [Fourteen arithmetic loops](adaptive-x87/rev56/focused/launches.csv) | 110/112 | [1.044× to 2.748×](adaptive-x87/rev56/focused/summary.csv) |
| [Eight other expressions](adaptive-x87/rev56/variants/launches.csv) | 32/32 | [1.245× to 1.593×](adaptive-x87/rev56/variants/summary.csv) |
| [Six indexed reductions](adaptive-x87/rev56/arrays/launches.csv) | 24/24 | [1.591× to 3.364×](adaptive-x87/rev56/arrays/summary.csv) |

The adaptive build won 166 of 168 launch pairs across the 28 individual kernels. In the first add64 pair it took 0.5379 ms against 0.5314 ms. In the second inexact53 pair it took 0.5230 ms against 0.5222 ms. All 42 [arithmetic medians on three pinned cores](adaptive-x87/rev56/bound/affinity.csv) improved. The [precision switching loop](adaptive-x87/rev56/variants/samples.txt) took 0.473 ms against 0.753 ms. The adaptive build corrected both fields in seven kernels and the status word alone in another eleven. The legacy loop checks a checksum.

The [unsigned division chains](adaptive-x87/rev56/focused/summary.csv) ran 14.275×, 9.669× and 1.686× as fast as the reduced build. Relative to revision 52, [MMX transitions](adaptive-x87/rev56/aliases/summary.csv) measured 5.331× for indexed transfers, 5.692× for MMX and XMM transfers and 1.210× for EMMS followed by a load. The [17 wider workload checksums](adaptive-x87/rev56/cross-check.txt) matched across both CRT settings with the reduced and adaptive builds.

The [host run](adaptive-x87/rev56/host.txt) passed 102 workspace tests, two AArch64 tests under QEMU, both Wine bridges and cache stress. The bridge test includes the static NtContinue import. OMEN compared 169,077 case executions against native x86 with no differences and checked 54,354,445 generated instructions. These counts include repeated cases across configurations.

All 30 checks passed in the [release replay](adaptive-x87/rev56/replay.txt). The [manifest](adaptive-x87/rev56/verified.csv) covers 535 file hashes from [31 physical runs](adaptive-x87/rev56/all-loaders.txt). The [control word sweep](adaptive-x87/rev56/control.csv), [exception records](adaptive-x87/rev56/exceptions.csv), [legacy tags](adaptive-x87/rev56/tags-rev56.csv) and [split-page accesses](adaptive-x87/rev56/split.csv) matched the Ryzen. The [additional Wine runs](adaptive-x87/rev56/apc.txt) repeated all 19,360 context edits with profiling enabled and separately with the inline branch cache disabled. Both matched the native stream.

The [callback benchmark](adaptive-x87/rev56/callbacks/summary.csv) compares with the revision 53 context recovery build. It measures 256 faults per sample without queued APCs. Normal handler returns took 8.412 ms against 34.176 ms, a 4.063× speedup. RtlRestoreContext took 9.018 ms against 26.190 ms, a 2.904× speedup. Revision 56 won [all eight launch pairs](adaptive-x87/rev56/callbacks/launches.csv). These timings include dispatcher improvements from revision 54. They do not measure the latency of an APC.

### OpenTTD 16.0 on the Pixel with revision 56

All 78 [canonical saves](adaptive-x87/rev56/openttd/balanced.jsonl) matched across the [three engines](adaptive-x87/rev56/openttd/device-hashes.txt). The [medians](adaptive-x87/rev56/openttd/balanced.csv) exclude the first round. The remaining twelve rounds cover all six engine orders twice. Battery temperatures ranged from 27.5 to 28.3 °C.

| Engine | 20 ticks, s | 100,000 ticks, s | Long minus short, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 2.198 | 4.718 | 2.572 | 38,868 |
| Reduced | 2.688 | 7.126 | 4.480 | 22,319 |
| Adaptive | 2.700 | 6.980 | 4.298 | 23,265 |

The adaptive build took 2.05% less time end to end and won eleven of twelve warmed comparisons. The median reduction within rounds was 1.88%. The short-run median increased by 0.44%. Subtracting the short time from the long time in each pair gave a 4.07% lower median for the remaining 99,980 ticks. That estimate favoured the adaptive build in eleven rounds, with a median reduction of 3.43% within rounds.

The same end-to-end comparison was 0.90% faster for [revision 55](#openttd-160-on-the-pixel-with-revision-55) and 0.91% slower for [revision 54](#openttd-160-on-the-pixel-with-revision-54). These measurements cover one workload and cannot attribute the difference to x87 alone.

## Revision 55 and single-block decoding

A second run of the control word probe with `HEX_V2_TRACE=0` stopped on FXSAVE64 before producing a record. Disabling chaining, dead-flag elimination or the inline branch cache separately left the results intact. A separate decoder test also found that the older path rejected FSTPNCE.

RUNE v2 normally [decodes a region](../crates/hex-charm/src/trace.rs) with its own instruction checks. Turning off trace fusion or limiting the region to one block sent the same instructions to the linear decoder. That decoder asked SPELL to translate them before allowing RUNE to proceed. SPELL supports a smaller set of instructions. Revision 55 lets the v2 linear decoder accept the x87 and MMX forms that v2 implements directly. It still rejects invalid encodings and checks for LOCK. The older backend retains its original checks.

The [decoder test](../crates/hex-charm/src/v2/x87/tests.rs) checks 24,576 escape encodings per mode, including 12 prefix choices. Both modes accepted 20,460 and rejected 4,116. This counts encodings. It does not test the numerical result of each one. The test also checks a single block containing FXSAVE64, FXRSTOR64, PADDB and EMMS. [OMEN](../crates/hex-omen/src/suite.rs) now repeats its x87 and state image comparisons in both configurations with trace fusion disabled.

The [same Win64 executable](adaptive-x87/rev55/single-block.txt) reproduced the FXSAVE64 stop with revision 54 and completed all 458,752 records with revision 55. A further run disabled chaining, dead-flag elimination and inline branch caching alongside trace fusion. Its output still matched the native stream. On the Pixel, single-block mode also passed [14,112 context edits](adaptive-x87/rev55/edits.csv) and 16,384 MMX sequences.

## Revision 55 on the Pixel 7 Pro

The [release DLL](adaptive-x87/rev55/hashes.txt) has SHA-256 `fbd38c13e44bb603aa74a1ee4db6781cdbbc66d8548824d34d8ecf5da06418dc`. The table compares warm medians on the same phone against the reduced DLL from the base commit. Each launch pair uses both builds. Their order alternates between pairs.

| Workload | Faster launch pairs | Reduced time divided by adaptive time |
| --- | ---: | ---: |
| [Legacy loop](adaptive-x87/rev55/samples.txt) | 6/6 | [1.766×](adaptive-x87/rev55/summary.csv) |
| [Fourteen arithmetic loops](adaptive-x87/rev55/focused/launches.csv) | 111/112 | [1.046× to 2.786×](adaptive-x87/rev55/focused/summary.csv) |
| [Eight other expressions](adaptive-x87/rev55/variants/launches.csv) | 32/32 | [1.257× to 1.785×](adaptive-x87/rev55/variants/summary.csv) |
| [Six indexed reductions](adaptive-x87/rev55/arrays/launches.csv) | 24/24 | [1.463× to 2.916×](adaptive-x87/rev55/arrays/summary.csv) |

The adaptive build won 167 of 168 launch pairs across the 28 kernels. The seventh wide53 launch took 0.5354 ms against 0.5299 ms. The fourteen arithmetic kernels also improved on each of [three pinned cores](adaptive-x87/rev55/bound/affinity.csv). The legacy loop checks a checksum. Each individual kernel checks both the result bits and the x87 status word. The reduced build matched both on ten kernels, differed only in status on eleven and differed in both fields on seven. For example, the [precision switching loop](adaptive-x87/rev55/variants/samples.txt) took 0.469 ms against 0.794 ms and corrected both fields.

The [three unsigned division chains](adaptive-x87/rev55/focused/summary.csv) ran 14.459×, 9.778× and 1.685× as fast as the reduced build. The [MMX transfer comparison](adaptive-x87/rev55/aliases/summary.csv) used revision 52 and measured 5.818× for indexed transfers, 6.115× for MMX and XMM transfers and 1.343× for EMMS followed by a load. The [17 wider workload checksums](adaptive-x87/rev55/cross-check.txt) matched across the reduced and adaptive DLLs with both CRT settings.

The [host checks](adaptive-x87/rev55/host.txt) passed 100 workspace tests, two AArch64 tests under QEMU, both Wine bridges and cache stress. OMEN reported no differences in 169,077 case executions against the Ryzen and checked 54,354,445 generated instructions. The two runs with trace fusion disabled include 44,569 additional x87 and state image comparisons each. The counts include repeated cases across configurations.

The [Wine replay](adaptive-x87/rev55/replay.txt) passed all 30 checks, including the three single-block comparisons. The [manifest](adaptive-x87/rev55/verified.csv) identifies 535 files from 31 physical runs. The [loader records](adaptive-x87/rev55/all-loaders.txt) identify the DLL used by each process. The [control word sweep](adaptive-x87/rev55/control.csv), [arithmetic exception comparisons](adaptive-x87/rev55/exceptions.csv), [legacy tag images](adaptive-x87/rev55/tags-rev55.csv) and [split-page accesses](adaptive-x87/rev55/split.csv) all matched their Ryzen references.

Against the [revision 53 context recovery build](adaptive-x87/rev55/callbacks/hashes.txt), [256 normal handler returns](adaptive-x87/rev55/callbacks/summary.csv) took 9.333 ms against 34.396 ms. RtlRestoreContext took 9.342 ms against 26.636 ms. These are improvements of 3.685× and 2.851× respectively. The [eight launch pairs](adaptive-x87/rev55/callbacks/launches.csv) all favoured revision 55. This comparison includes the dispatcher changes introduced in [revision 54](#direct-ntcontinue-and-rejected-requests).

### OpenTTD 16.0 on the Pixel with revision 55

The [isolated three-engine run](adaptive-x87/rev55/openttd/device-hashes.txt) matched all 78 [canonical saves](adaptive-x87/rev55/openttd/balanced.jsonl). The [medians](adaptive-x87/rev55/openttd/balanced.csv) exclude the first round. Rounds 2–13 cover all six engine orders twice. Battery readings ranged from 27.9 to 28.6 °C.

| Engine | 20 ticks, s | 100,000 ticks, s | Long minus short, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 2.200 | 4.791 | 2.541 | 39,346 |
| Reduced | 2.701 | 7.014 | 4.311 | 23,190 |
| Adaptive | 2.679 | 6.951 | 4.247 | 23,539 |

The adaptive build took 0.90% less time end to end and won seven of twelve warmed comparisons. Comparing within each round gave a median reduction of 0.60%. The short-run median was 0.81% lower. Subtracting each short run from its corresponding long run gave a 1.48% lower median duration for the remaining 99,980 ticks. That estimate favoured the adaptive build in only five rounds, with a median increase of 0.19% within rounds.

The end-to-end difference is small and [revision 54](#openttd-160-on-the-pixel-with-revision-54) moved in the opposite direction. This result is consistent with similar performance for this game on this handset. It cannot establish a repeatable whole-game improvement or isolate the contribution of x87 instructions.

## Revision 54 on the Pixel 7 Pro

The [release DLL](adaptive-x87/rev54/hashes.txt) has SHA-256 `0a5442d7e37970d8fdf2d205a40099e5d1bf65edb02cdce8933b835109d5a8c5`. The physical runs used a Pixel 7 Pro with Android 17 over USB. The reduced comparator comes from the base commit. Each pair launches both builds in alternating order. The table compares medians after warm-up.

| Workload | Faster launch pairs | Reduced time divided by adaptive time |
| --- | ---: | ---: |
| [Legacy loop](adaptive-x87/rev54/samples.txt) | 6/6 | [1.556×](adaptive-x87/rev54/summary.csv) |
| [Fourteen arithmetic loops](adaptive-x87/rev54/focused/launches.csv) | 111/112 | [1.039× to 2.764×](adaptive-x87/rev54/focused/summary.csv) |
| [Eight other expressions](adaptive-x87/rev54/variants/launches.csv) | 32/32 | [1.246× to 1.744×](adaptive-x87/rev54/variants/summary.csv) |
| [Six indexed reductions](adaptive-x87/rev54/arrays/launches.csv) | 24/24 | [1.543× to 3.139×](adaptive-x87/rev54/arrays/summary.csv) |

Across the 28 individual x87 kernels the adaptive build won 167 of 168 pairs. In the eighth add64 pair it took 0.5276 ms against 0.5266 ms. All 42 [pinned arithmetic medians](adaptive-x87/rev54/bound/affinity.csv) improved on CPUs 0, 4 and 6. The [precision switching loop](adaptive-x87/rev54/variants/summary.csv) took 0.477 ms against 0.790 ms. The reduced build returned a different value in that loop. The [17 wider workload checksums](adaptive-x87/rev54/cross-check.txt) agreed across both DLLs and both CRT settings.

The three [unsigned division chains](adaptive-x87/rev54/focused/summary.csv) ran 14.280×, 9.645× and 1.682× as fast as the base build. A separate [MMX comparison](adaptive-x87/rev54/aliases/summary.csv) used revision 52 because it supported the same transfers. It measured 5.238× for indexed transfers, 5.442× for transfers between MMX and XMM and 1.249× for EMMS followed by a load.

### Checking all control word encodings

The [control word probe](../crates/hex-rune/tests/x87-control.c) loads every 16-bit pattern at the same instruction address for each of four operations on live binary80 inputs. It captures the control word, status, physical occupancy and both register payloads with FXSAVE before a waiting instruction could deliver an unmasked exception. A fifth sweep sets the six sticky flags from bits 6–11 of the input before FLDCW. Every combination of flags and masks occurs 16 times. The [checker](../scripts/summarise-x87-control.py) independently derives the normalised control word, ES and B and checks the preserved payload and flags for this sweep.

Two further sweeps force all exceptions masked so that the load, addition and store can finish. The initial precision flag is clear in one sweep and set in the other. The sign, exponent gap and low fraction bits vary. These sweeps check the stored double and both popped physical registers. The runner inspects the Win64 binary for consecutive RSP-relative loads, FADDP and an RSP-relative store. A frame pointer would bypass the window. This check establishes eligibility only. It does not count how often a guard succeeds. Reserved settings and empty-register payloads describe this Ryzen.

All [458,752 records](adaptive-x87/rev54/control.csv) matched the Ryzen on the Pixel. In the sticky sweep, 53,872 of 65,536 control word loads exposed a pending exception. There are three combinations per exception that avoid exposing one. Six independent exceptions and 16 repetitions give 3⁶ × 16 = 11,664 cases without a pending exception.

### Handler return timings

The [comparator](adaptive-x87/rev54/callbacks/hashes.txt) was the revision 53 context recovery build. Both builds ran the same Win64 executable and used the same formatter. A sample includes 256 deliberate read faults, handler edits to ST(0), resumption, checking the value and status after each fault and checking the count. It measures the complete callback path. The test alternates the order of the two paths and omits the first sample of each per process. Four alternating pairs give 20 timed samples per cell and [24,576 faults](adaptive-x87/rev54/callbacks/faults.csv) including warm-up.

| Path | Earlier median, ms | Revision 54 median, ms | [Speedup](adaptive-x87/rev54/callbacks/summary.csv) |
| --- | ---: | ---: | ---: |
| Handler returns normally | 33.629 | 10.157 | 3.311× |
| RtlRestoreContext | 25.792 | 9.587 | 2.690× |

Both paths improved in [all four launch pairs](adaptive-x87/rev54/callbacks/launches.csv). The later revision 54 launches were quicker than the earlier ones. The comparison includes all launches and does not isolate the contribution of each dispatcher change. Direct NtContinue is excluded because the earlier build could not complete it.

### Integrated checks on revision 54

The [host run](adaptive-x87/rev54/host.txt) passed 99 workspace tests, two AArch64 tests under QEMU, both Wine bridges and cache stress. OMEN reported zero mismatches in 79,939 case executions and checked 24,540,781 generated instructions. The [release replay](adaptive-x87/rev54/replay.txt) passed all 27 checks with the Win64 binaries used on the phone. I checked [481 file hashes](adaptive-x87/rev54/verified.csv) from [28 physical runs](adaptive-x87/rev54/all-loaders.txt).

The comparisons include [14,112 edited contexts](adaptive-x87/rev54/edits.csv), [245,760 arithmetic exception records](adaptive-x87/rev54/exceptions.csv), [938 page placements](adaptive-x87/rev54/split.csv) and [2,097,152 tag images](adaptive-x87/rev54/tags-rev54.csv). The [revision 52 tag reference](adaptive-x87/rev54/tags-reference.txt) comes from the earlier Wine run. The executable code sections match. The PE files have different hashes.

### OpenTTD 16.0 on the Pixel with revision 54

The [three-engine comparison](adaptive-x87/rev54/openttd/device-hashes.txt) reproduced all 78 [canonical saves](adaptive-x87/rev54/openttd/balanced.jsonl). Each engine ran first, second and third four times each after warm-up. The [medians](adaptive-x87/rev54/openttd/balanced.csv) exclude round one. The battery readings ranged from 27.5 to 28.4 °C.

| Engine | 20 ticks, s | 100,000 ticks, s | Long minus short, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 2.183 | 4.749 | 2.564 | 38,989 |
| Reduced | 2.650 | 6.953 | 4.326 | 23,113 |
| Adaptive | 2.672 | 7.016 | 4.306 | 23,217 |

Revision 54 took 0.91% longer end to end and won three of twelve warmed long runs. The median change within each round was a 0.22% increase. The 20-tick median rose by 0.82%. Subtracting each short run from its corresponding long run gave a 0.45% lower median duration for the remaining ticks, with six wins in twelve pairs. That calculation is sensitive to the time spent starting the game.

## Pixel results after context recovery changes

The [release DLL](adaptive-x87/rev53-context/hashes.txt) has SHA-256 `7aa721b4f7d029239dff57553b2cef3b80fc9377acd0362dd1522f3171143769`. The [file manifest](adaptive-x87/rev53-context/verified.csv) and [loader records](adaptive-x87/rev53-context/all-loaders.txt) identify the binaries used in the physical runs on a Pixel 7 Pro with Android 17. The reduced comparator is the original DLL from the base commit.

| Workload | Faster launch pairs | Ratio of reduced to adaptive medians |
| --- | ---: | ---: |
| [Legacy loop](adaptive-x87/rev53-context/samples.txt) | 6/6 | [1.938×](adaptive-x87/rev53-context/summary.csv) |
| [Fourteen arithmetic loops](adaptive-x87/rev53-context/focused/launches.csv) | 110/112 | [1.046× to 2.762×](adaptive-x87/rev53-context/focused/summary.csv) |
| [Eight other expressions](adaptive-x87/rev53-context/variants/launches.csv) | 32/32 | [1.248× to 1.687×](adaptive-x87/rev53-context/variants/summary.csv) |
| [Six indexed reductions](adaptive-x87/rev53-context/arrays/launches.csv) | 24/24 | [1.369× to 2.719×](adaptive-x87/rev53-context/arrays/summary.csv) |

The 28 individual x87 kernels won 166 of 168 launch pairs. The two slower launches were both add64. The fourteen arithmetic kernels also improved on [each of three pinned cores](adaptive-x87/rev53-context/bound/affinity.csv). The loop that switches precision took 0.526 ms against 0.792 ms. The legacy loop varied substantially between runs, including on the reduced build. Compare each candidate with its own alternating baseline. These measurements do not isolate the effect of the handler changes on speed.

The three [unsigned division chains](adaptive-x87/rev53-context/focused/summary.csv) ran 14.278×, 9.664× and 1.653× as fast as the reduced build. The separate [MMX transition comparison](adaptive-x87/rev53-context/aliases/summary.csv) used revision 52 as its baseline. It measured 5.960× for indexed transfers, 6.204× for MMX and XMM transfers and 1.238× for EMMS followed by a load.

The [host run](adaptive-x87/rev53-context/host.txt) passed 97 workspace tests, two ARM64 tests under QEMU, both Wine bridges and cache stress. OMEN reported zero differences in 79,939 case executions and checked 24,540,781 generated instructions. All 25 checks passed in the [release replay](adaptive-x87/rev53-context/replay.txt) with the same Win64 binaries as the phone. I verified 448 file hashes across the 26 physical runs. The replay includes [edited contexts](adaptive-x87/rev53-context/edits.csv), [arithmetic exceptions](adaptive-x87/rev53-context/exceptions.csv), [split accesses](adaptive-x87/rev53-context/split.csv) and the REP MOVSB probe.

### OpenTTD after context recovery changes

The [isolated comparison](adaptive-x87/rev53-context/openttd/device-hashes.txt) ran OpenTTD 16.0 on the same Pixel over USB. All 78 [canonical saves](adaptive-x87/rev53-context/openttd/balanced.jsonl) matched the reference. The table gives [medians](adaptive-x87/rev53-context/openttd/balanced.csv) for rounds 2–13. Each of the six engine orders occurred twice in these rounds. Battery temperatures ranged from 27.7 to 28.5 °C.

| Engine | 20 ticks, s | 100,000 ticks, s | Long minus short, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 2.156 | 4.736 | 2.577 | 38,803 |
| Reduced | 2.672 | 7.018 | 4.356 | 22,954 |
| Adaptive | 2.687 | 7.070 | 4.325 | 23,118 |

**The adaptive build took 0.74% longer end to end**, winning two of 12 warmed long runs. The short run took 0.58% longer by median. Subtracting each short run from its corresponding long run gave a 0.71% lower median for the remaining 99,980 ticks, with six wins in 12 comparisons. That estimate is sensitive to the short-run timings. Comparing the two engines within each round gave a median increase of 0.36% for that same interval. These results establish neither a whole-game speedup nor performance parity. This workload also includes startup, file operations and code outside the x87 paths.

## Revision 53 and the x87 register file

### Restoring edited tags

A legacy environment can mark a physical slot empty, normal, zero or special. An application can also edit that field without changing the ten-byte value. For example, an application might mark a zero as normal. The Ryzen recognises the empty tag but derives all other classifications from the actual payload. Revision 52 accepted the supplied classification. A following FNSTENV or FNSAVE could therefore report the wrong tag.

[HEX now reclassifies occupied slots](../crates/hex-charm/src/v2/x87/mod.rs) after [installing the complete image](../crates/hex-charm/src/v2/x87/image.rs). FLDENV changes TOP but retains the physical payloads. FRSTOR also loads eight logical values into physical slots starting at the restored TOP. Both paths stage the whole input before modifying guest state. This also keeps the tag assumptions used by the arithmetic shortcuts valid.

The [fixture](../crates/hex-rune/tests/x87-tags.c) exercises all 65,536 tag words at every TOP, with both 14-byte and 28-byte environments and both instructions. It checks all 108 output bytes. Each group of 256 images stores one complete reference image and every resulting tag word. Any change outside the tag field within that group fails the executable. The [independent checker](../scripts/summarise-x87-tags.py) builds the expected bytes from the eight input values, the logical stack rotation and the empty slots.

| Restore | Environment | Cases | [Revision 52 differences](adaptive-x87/rev53/tags-rev52.csv) | [Revision 53 differences](adaptive-x87/rev53/tags-rev53.csv) |
| --- | ---: | ---: | ---: | ---: |
| FRSTOR | 14 bytes | 524,288 | 522,240 | 0 |
| FRSTOR | 28 bytes | 524,288 | 522,240 | 0 |
| FLDENV | 14 bytes | 524,288 | 522,240 | 0 |
| FLDENV | 28 bytes | 524,288 | 522,240 | 0 |

The [same Win64 executable](adaptive-x87/rev53/tags-reference.txt) ran under both DLLs in Wine and QEMU. The Pixel ran revision 53. In the older build, each slot had just two matching inputs out of four, empty or the actual class. That gives 256 matching words per TOP. The 2,088,960 differences all involved tags. This deliberately exhaustive set of edits says little about how often applications encounter them.

### MMX transitions and packed arithmetic

[The MMX emitter](../crates/hex-charm/src/v2/x87/mmx.rs) uses the physical significands directly. Each operation checks for a pending x87 exception before any guest access. A write sets the destination exponent to all ones. Its tag becomes special. Any other empty slot needs its stale value reclassified because MMX makes every register occupied. HEX checks for a tag of 11 with a shifted AND and a mask. If no empty slot remains, the other tags are already correct. Otherwise the helper reconstructs the complete tag word. Both paths clear TOP and preserve condition codes. EMMS clears TOP and marks every slot empty without changing the payloads.

The [guard test](../crates/hex-charm/src/v2/x87/tests.rs) enumerates every tag word for a read and for each of eight destinations. It checks the generated pending trap, the distinction between MMX and XMM encodings and the FPSR save and restore around saturating arithmetic. ARM64 can set its cumulative saturation flag during an integer operation. Restoring FPSR keeps this change private. Shift counts are compared at their full unsigned width before converting to the signed byte used by NEON.

The new operations include packed addition and subtraction, saturation, comparisons, packing, interleaving, multiplication, multiply-add, shifts, logical operations and word shuffles. [OMEN](../crates/hex-omen/src/suite.rs) adds 4,344 MMX executions across register, memory, immediate and self-aliasing forms and 512 checks of the two legacy restore instructions. The [Win64 MMX probe](../crates/hex-rune/tests/x87-mmx.c) preserves the 4,096 transfer cases and adds 12,288 packed sequences. The [delayed exception tests](adaptive-x87/rev53/pending-device.txt) now include a transfer, a packed register addition, a memory multiply-add and EMMS.

The [page test](adaptive-x87/rev53/split.csv) adds 70 placements, including 46 faults. PINSRW reads two bytes. PUNPCKLBW, PUNPCKLWD and PUNPCKLDQ read four. PADDW and MOVQ read eight. A faulting MOVQ store must leave the accessible bytes untouched. All 938 placements matched native results, including 914 total faults.

The [transition benchmark](../crates/hex-rune/tests/x87-aliases.c) compares against revision 52 because it supported the same transfers with a complete tag reconstruction on each operation. The general reduced-precision comparison follows separately. Each loop executes 131,072 iterations. The [four alternating launch pairs](adaptive-x87/rev53/aliases/launches.csv) gave 12 wins in 12 comparisons, with five measured trials per launch after warm-up.

| Loop | Revision 52, ms | Revision 53, ms | [Speedup](adaptive-x87/rev53/aliases/summary.csv) |
| --- | ---: | ---: | ---: |
| Indexed memory to MMX, then MMX to MMX | 6.34950 | 1.20170 | 5.284× |
| MMX to XMM and back | 6.02415 | 1.08685 | 5.543× |
| EMMS then memory to MMX | 5.53765 | 4.82550 | 1.148× |

The last loop forces the helper every time. None of the three timings measures packed arithmetic throughput. The [hashes](adaptive-x87/rev53/aliases/hashes.txt) identify revision 52 in the runner’s first DLL slot, which has the historical filename `reduced.dll`.

### Integrated validation on revision 53

The [release DLL](adaptive-x87/rev53/hashes.txt) has SHA-256 `bfcc513e8c3e29927e3245aba186001311b981c05f94e0c181562ddd12d97b80`. [File hashes](adaptive-x87/rev53/verified.csv) and [loader traces](adaptive-x87/rev53/all-loaders.txt) link the 25 physical runs to this build. The table compares against the original reduced DLL on the Pixel 7 Pro running Android 17. It uses the same timing protocol as [revision 52](#integrated-validation-on-revision-52). Ratios compare pooled medians, and wins compare the medians within each pair of launches.

| x87 workload | Launch wins | Speedup by kernel |
| --- | ---: | ---: |
| [Legacy loop](adaptive-x87/rev53/samples.txt) | 6/6 | [1.375×](adaptive-x87/rev53/summary.csv) |
| [Fourteen arithmetic loops](adaptive-x87/rev53/focused/launches.csv) | 109/112 | [1.038× to 2.777×](adaptive-x87/rev53/focused/summary.csv) |
| [Eight other expressions](adaptive-x87/rev53/variants/launches.csv) | 30/32 | [1.159× to 1.655×](adaptive-x87/rev53/variants/summary.csv) |
| [Six indexed reductions](adaptive-x87/rev53/arrays/launches.csv) | 24/24 | [1.582× to 3.120×](adaptive-x87/rev53/arrays/summary.csv) |

The legacy loop took 7.264 ms against 9.9845 ms for the reduced DLL. The longer arithmetic run lost two comparisons on add64 and one on inexact53. Two multiply53 launches also took longer. All 28 kernel medians improved, as did [all 42 pinned x87 medians](adaptive-x87/rev53/bound/affinity.csv). The three unsigned division chains ran 14.262×, 9.654× and 1.655× as fast as the reduced build. All [17 cross-workload checksums](adaptive-x87/rev53/cross-check.txt) agreed across both DLLs and CRT settings.

The [host results](adaptive-x87/rev53/host.txt) cover 95 workspace tests, two ARM64 tests under QEMU, both Wine bridges, cache stress and 79,939 OMEN case executions with zero mismatches. OMEN checked 24,540,781 generated instructions. The [24 Wine replay checks](adaptive-x87/rev53/replay.txt) used the release DLL and physical test binaries, including the [245,760 exception records](adaptive-x87/rev53/exceptions.csv), [40 fault retries](adaptive-x87/rev53/recovery.txt) and [short transcendental suite](adaptive-x87/rev53/trans.csv). The timing comparisons use physical runs only.

### OpenTTD 16.0 on the Pixel with revision 53

I repeated the [balanced three-engine comparison](#openttd-160-on-the-pixel-with-revision-49) with a fresh [deployment](adaptive-x87/rev53/openttd/device-hashes.txt). All 78 [timed saves](adaptive-x87/rev53/openttd/balanced.jsonl) matched the Linux reference. The [measurements](adaptive-x87/rev53/openttd/balanced.csv) retain round one, in which only the long runs recorded cache hits for the HEX builds. Medians use rounds 2 to 13. Each six-round block contains every launch order once.

| Engine | 20 ticks, s | 100,000 ticks, s | Paired difference, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 2.160 | 4.737 | 2.591 | 38,595 |
| Reduced | 2.639 | 7.038 | 4.338 | 23,048 |
| Adaptive, revision 53 | 2.719 | 7.014 | 4.243 | 23,567 |

The long-run median fell by **0.34%**, with seven wins in 12 warmed comparisons. The short-run median rose by **3.00%**, with only three wins. Subtracting each short time from its corresponding long time gave a 2.19% lower median for 99,980 ticks, with nine wins. The short-run slowdown favours the adaptive build in the subtraction. The total time for 100,000 ticks is the more useful number for someone launching the game. It is close to parity on this handset. These runs do not isolate x87 or MMX time.

## Revision 52 and indexed array reductions

The earlier speed tests favoured arithmetic over stack operands. The [array probe](../crates/hex-rune/tests/x87-arrays.c) instead sums 131,072 changing elements, computes a dot product or sums squares followed by a square root. It carries an x87 accumulator in ST(0) and uses indexed addresses. The elements are positive multiples of 2⁻¹⁰ through one. This is a deliberate test of exact accumulation over arrays. It does not estimate how often arbitrary floating-point data meets the guard.

[Revision 51](adaptive-x87/rev51/arrays/summary.csv) took 6.43 ms for the 53-bit sum and 14.72 ms for the dot product. Its reduced-precision comparator took 1.06 ms and 2.12 ms respectively. All six variants lost time. The reduced build also missed PE on both norms. The results led to the [indexed reduction path](../crates/hex-charm/src/v2/x87/window/arrays.rs).

### When a running sum is safe

* A direct loop must end in an increment or decrement of the 64-bit index and JNE to the first access. The only eligible sequences are FADD from memory, or FLD followed by a multiply and FADDP ST(1), ST(0). The multiply must square ST(0) or use a second indexed memory operand. HEX rejects entries inside the sequence and retains ordered loads. The [entry test](../crates/hex-charm/src/v2/x87/tests.rs) checks the acquire-load and barrier encodings on both paths, the private branch and five rejected shapes.
* Every external entry starts with ordinary execution. Only the internal back edge can carry a non-zero D14. To enable it, HEX checks for PC=53 or 64, masked exceptions, no pending exception, clear C1, TOP seven, a single valid tag at physical register 7 and a positive normal accumulator. It must be a multiple of 2⁻²⁴ strictly below 2²⁸. The explicit integer bit is checked before conversion.
* Each fresh input must be positive, a multiple of 2⁻¹² and strictly below 2¹⁴. A product or square is therefore a multiple of 2⁻²⁴ below 2²⁸. Adding either a single input or this product gives a sum below 2²⁹, needing at most 53 significant bits. The ARM64 operations are exact in every rounding mode and cannot change FPSR. Once a sum reaches 2²⁸ it is valid for this iteration, but HEX clears D14 before continuing. The [Z3 checks](../scripts/prove-x87-arrays.py) cover the [shift predicates, bounds and exact conversion](adaptive-x87/rev52/arrays-proof.csv).
* Every successful iteration commits the accumulator, data pointer and any changed popped payload. The dot product also commits the first FLD before reading the second address. A failed guard uses the captured bits for that instruction and follows the ordinary instruction boundaries. A pending exception is checked before each waiting access on the ordinary path. This preserves memory access order even if a subsequent read faults.

The [recovery fixture](../crates/hex-rune/tests/x87-recovery.c) protects a page under the first or second operand after several successful iterations. The handler checks the faulting instruction, address, counter, carry and TOP. It records both physical payloads and changes both source arrays. Retrying a multiply must use the original first load and the new memory multiplier. All 40 [Pixel records](adaptive-x87/rev52/recovery.txt) matched native x86 and the Wine replay. The extra 1,536 OMEN executions vary signs, NaNs, precision, input bounds, sticky status and growth across the limit. They compare FNSAVE images including the popped product.

### Physical array timings

These are [medians on the Pixel](adaptive-x87/rev52/arrays/summary.csv) with four alternating AB/BA launch pairs. For each launch, trial zero warms the kernel and the following five trials count. All [24 launch comparisons](adaptive-x87/rev52/arrays/launches.csv) favoured revision 52. All 144 adaptive trial results, including the warm-ups, agreed with the native reference on result bits and SW.

| Expression | PC | Reduced, ms | Revision 52, ms | Ratio |
| --- | ---: | ---: | ---: | ---: |
| Sum | 53 | 1.03820 | 0.45445 | 2.285× |
| Sum | 64 | 0.97630 | 0.44715 | 2.183× |
| Dot product | 53 | 2.04715 | 1.15585 | 1.771× |
| Dot product | 64 | 1.96455 | 1.18225 | 1.662× |
| Euclidean norm | 53 | 2.05025 | 0.60220 | 3.405× |
| Euclidean norm | 64 | 1.99285 | 0.60450 | 3.297× |

The prototype run was interrupted before a complete comparison. A new comparison finished on the prototype. The integrated build produced a different DLL hash, so I repeated the measurements using the integrated DLL. This table uses only those final measurements. The reduced build was timed afresh in each run.

### Integrated validation on revision 52

The [release DLL](adaptive-x87/rev52/hashes.txt) has SHA-256 `6268726aa10538c62422398c7730a8621ef376167ffa7e836f9f7309e0cfd0f4`. The [per-run hashes](adaptive-x87/rev52/verified.csv) and [loader traces](adaptive-x87/rev52/all-loaders.txt) identify the binaries and test streams. The baseline is the unmodified reduced build from the base commit. Timing comes from the physical Pixel 7 Pro running Android 17.

| Workload | Adaptive wins in paired launches | Range of speedups from kernel medians |
| --- | ---: | ---: |
| [Legacy x87](adaptive-x87/rev52/samples.txt) | 6/6 | 1.680× |
| [Fourteen arithmetic loops](adaptive-x87/rev52/focused/launches.csv) | 112/112 | [1.050× to 2.755×](adaptive-x87/rev52/focused/summary.csv) |
| [Eight other expressions](adaptive-x87/rev52/variants/launches.csv) | 32/32 | [1.182× to 1.622×](adaptive-x87/rev52/variants/summary.csv) |
| [Six array reductions](adaptive-x87/rev52/arrays/launches.csv) | 24/24 | [1.662× to 3.405×](adaptive-x87/rev52/arrays/summary.csv) |

The [legacy median](adaptive-x87/rev52/summary.csv) was 5.737 ms versus 9.640 ms. Its checksum is a coarse check. The other three rows compare result bits and status against native x86-64, exclude trial zero from timings and use five timings per launch. The counts compare medians within each pair of launches. The ranges divide the pooled reduced median by the pooled adaptive median for each kernel. The fourteen arithmetic loops share launches, so 112 wins represent eight launch pairs. The [affinity experiment](adaptive-x87/rev52/bound/affinity.csv) also improved all 42 arithmetic medians across CPUs 0, 4 and 6. In the [shorter run](adaptive-x87/rev52/launches.csv), 27 of 28 x87 comparisons favoured the adaptive build. The first inexact53 launch took 0.52790 ms against 0.52750 ms. Some of the inputs exercise a narrow fast path repeatedly. These ratios do not predict the cost of an arbitrary instruction stream.

In the same eight launch pairs, the three unsigned division chains improved by **14.260×**, **10.067×** and **1.719×** in order of increasing divisor width. The [17 cross-workload checksums](adaptive-x87/rev52/cross-check.txt) agreed across both DLLs and both CRT settings.

The [host checks](adaptive-x87/rev52/host.txt) passed 94 workspace tests, two ARM64 worker tests under QEMU, both Wine bridges and the cache stress test. OMEN recorded zero mismatches across 75,083 executions including 41,151 extension cases, and checked 22,900,225 generated instructions. The execution count includes repeated inputs under different configurations.

The [Wine replay](adaptive-x87/rev52/replay.txt) used the same DLL and Win64 probes as the phone. It repeated the [245,760 exception records](adaptive-x87/rev52/exceptions.csv), [19 delayed exceptions](adaptive-x87/rev52/pending-device.txt), fault recovery, arithmetic and [transcendental comparisons](adaptive-x87/rev52/trans.csv). Timing fields from QEMU are excluded.

### OpenTTD 16.0 on the Pixel with revision 52

The [deployment hashes](adaptive-x87/rev52/openttd/device-hashes.txt) match the integrated comparison. I repeated the [three-engine protocol](#openttd-160-on-the-pixel-with-revision-49) with a fresh deployment. Earlier attempts stopped before deployment, during transfer or during startup probes. None produced a timed record. The completed run used one deployment and distinct loader traces for all three engines. All 78 [timed saves](adaptive-x87/rev52/openttd/balanced.jsonl) matched the independent Linux x86-64 reference for the corresponding tick count.

The [timing table](adaptive-x87/rev52/openttd/balanced.csv) retains all 13 rounds. The first short run had no cache hits on either HEX build. Both long runs had hits, so the medians below use rounds 2 to 13. Each block of six warmed rounds contained every launch order once. Each paired difference subtracts the time for 20 ticks from the time for 100,000 ticks in the same round before taking the median.

| Engine | 20 ticks, s | 100,000 ticks, s | Paired difference, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 2.184 | 4.822 | 2.633 | 37,970 |
| Reduced | 2.661 | 7.013 | 4.426 | 22,589 |
| Adaptive, revision 52 | 2.640 | 6.916 | 4.246 | 23,545 |

The adaptive build finished the long run sooner in eight of 12 warmed rounds and its median time was 1.38% lower. Subtracting startup gave seven wins and a 4.06% lower median. The median of the individual percentage changes was a 1.26% reduction, with results ranging from 12.58% shorter to 4.70% longer. This run suggests a small improvement. It cannot isolate x87’s contribution or establish a reliable speedup for games in general.

## Revision 51 and unmasked arithmetic exceptions

The [additional native tests](../crates/hex-charm/src/v2/x87/tests.rs) exercise all 64 exception mask combinations. They observe the state immediately after an operation, before any waiting instruction can deliver an exception. They add 3,207,680 comparisons on the Ryzen.

| Test | Cases | Inputs and checks |
| --- | ---: | --- |
| `arithmetic_masks` | 2,451,456 | All three precision settings and four rounding modes. Four popping binary operations on all pairs of 28 inputs, plus square root and rounding to integer. Check status, the remaining values and the pop. |
| `narrowing_masks` | 297,472 | 166 inputs, seven floating-point, integer and BCD stores, four rounding modes and PC=64. Check the proposed write against ten sentinel bytes and compare status including TOP. |
| `memory_arithmetic_masks` | 458,752 | 28 register inputs and 16 memory bit patterns at each width, eight operations and one precision and rounding choice per input pair. Compare status, occupancy and physical register 7, even after FCOMP pops it. |

A separate test now checks all six arithmetic flags on 20 register instructions, including all four integer-flag comparison forms. That extends the previous occupancy test to 81,920 cases. The [Win64 exception fixture](../crates/hex-rune/tests/x87-exceptions.c) covers 20 instruction forms, 16 inputs and all 768 combinations of precision, rounding and exception masks. It captures the control word, status, physical occupancy, two register payloads, eight destination bytes and the integer flags. The [validator](../scripts/summarise-x87-exceptions.py) checks block order and independently reconstructs the control word for every record.

| Observed difference on revision 50 | Affected records | Correction |
| --- | ---: | --- |
| Negative denormal square root | 1,536 | Invalid takes priority. Discard only the current instruction’s provisional denormal flag. |
| Exact tiny FST or FSTP | 3,072 | If underflow is unmasked, suppress the write and pop even when the subnormal result is exact. Masked underflow still requires precision loss. |
| Signalling NaN in a memory arithmetic operand | 6,144 | Preserve the signalling bit until both original payloads are compared. Standalone FLD retains its own conversion rule. |
| Unmasked FCOMI, FUCOMI and their popping forms | 9,216 | The Ryzen publishes the integer flags even when it suppresses the pop. Other processor profiles need separate measurement. |

The [earlier Win64 replay](adaptive-x87/rev51/rev50-exceptions.csv) differed from native x86-64 in 19,968 records. All 245,760 records matched on the [physical Pixel](adaptive-x87/rev51/pixel-exceptions.csv) and in a [fresh Wine replay](adaptive-x87/rev51/rev51-exceptions.csv) after these corrections. See the [stream hashes](adaptive-x87/rev51/exception-hashes.txt). The five difference columns can overlap within a record.

The [delayed exception probe](../crates/hex-rune/tests/x87-pending.c) additionally waits for delivery. Its four new cases check negative square root with and without a previous sticky DE and a store of exactly 2⁻¹⁴⁹ to binary32 or 2⁻¹⁰⁷⁴ to binary64. The [Pixel handler](adaptive-x87/rev51/pending-device.txt) observed the same values, status, control, address checks and untouched destinations as the [native Linux handler](adaptive-x87/rev51/pending-native.txt). The [Windows traces](adaptive-x87/rev51/exceptions.txt) distinguish invalid operation from denormal and underflow. Both Wine bridges passed and the RUNE v2 bridge counted 19 delayed exceptions.

The [host checks](adaptive-x87/rev51/host.txt) passed 93 workspace tests, two ARM64 worker tests under QEMU and 73,547 OMEN case executions. The [release replay](adaptive-x87/rev51/replay.txt) checked the same DLL used on the [phone](adaptive-x87/rev51/verified.csv).

The [legacy x87 median](adaptive-x87/rev51/summary.csv) was 5.9015 ms against 9.2685 ms for reduced precision. All 14 medians in the [eight-pair comparison](adaptive-x87/rev51/focused/summary.csv) improved, with [106 wins in 112 comparisons](adaptive-x87/rev51/focused/launches.csv). All [eight other expression shapes](adaptive-x87/rev51/variants/summary.csv) and [42 fixed CPU medians](adaptive-x87/rev51/bound/affinity.csv) improved. Indexed reductions remained substantially slower until revision 52.

## Revision 50 and simultaneous stack faults

An x87 push can read an empty source and meet an occupied destination at the same time. The Ryzen reports a stack fault with C1 clear in that case. The earlier [step helper](../crates/hex-charm/src/v2/x87/mod.rs) tested the destination first and set C1 for overflow. The helper now checks the source first for FLD ST(i), FXTRACT, FSINCOS and FPTAN. This priority also applies when invalid operation is unmasked and the instruction cannot commit either register.

A separate issue appeared in unmasked comparisons. The processor updates C0, C2 and C3 when FCOM or FUCOM encounters an invalid or denormal operand, even when a requested pop is suppressed. HEX now preserves those bits when it raises the pending exception. This rule applies to x87 comparison codes. Integer flags for FCOMI and FUCOMI are handled separately.

In revision 50 the [native test](../crates/hex-charm/src/v2/x87/tests.rs) restored all 256 physical occupancy patterns at each of eight TOP values for 16 register instructions. It tried both the default control word and unmasked invalid operation, giving 65,536 comparisons. It checked the status word, abridged tags and all ten bytes of every register, including empty slots. The additional integer flag checks arrived in revision 51.

The independent [Win64 probe](../crates/hex-rune/tests/x87-stack.c) uses a different set of register payloads. It compares the default control word with invalid and denormal exceptions unmasked together and adds ordered and unordered comparisons with subnormal and quiet NaN inputs. Under Wine and QEMU, revision 49 differed from the native x86-64 build in 14,848 of 81,920 records. All differences were in status. Of those, 4,096 changed C1 and the remaining 10,752 changed comparison codes. Revision 50 matched the native stream in full under QEMU and on the Pixel. See the [breakdown](adaptive-x87/rev50/stack.csv) and [stream hashes](adaptive-x87/rev50/stack-hashes.txt).

### Timing and regression checks on revision 50

The [Pixel 7 Pro measurements](adaptive-x87/rev50/summary.csv) give 5.445 ms for legacy x87 against 10.5145 ms with reduced precision. All 14 [focused x87 tests](adaptive-x87/rev50/focused/summary.csv) were faster. The candidate matched the Ryzen 9 3900X on [81,920 newly tested stack and comparison cases](adaptive-x87/rev50/stack.csv), including 14,848 status differences in the previous build. The [balanced OpenTTD comparison](adaptive-x87/rev50/openttd/balanced.csv) split six wins each with a 1.44% lower paired median. The [revision 50 DLL](adaptive-x87/rev50/hashes.txt) predates the additional exception and array work.

The [host log](adaptive-x87/rev50/host.txt) records 90 passing workspace tests, the two AArch64 worker tests, 73,547 OMEN executions with zero mismatches, disassembly of 21,845,505 generated instructions, both Wine bridges and the 2 MiB cache stress test. The [19 release DLL checks](adaptive-x87/rev50/replay.txt) used a separate prefix. See the [binary and record hashes](adaptive-x87/rev50/verified.csv) and [Pixel loader traces](adaptive-x87/rev50/all-loaders.txt). The release DLL measured 1,737,728 bytes.

The following comparisons repeat the revision 49 protocol on the same Pixel. Ratios divide the reduced median time by the adaptive median time. Each focused launch contributes five samples per kernel. The launch counts compare the medians within one launch pair. The three CPU measurements use two pairs per CPU.

| Pixel benchmark | Result | Reduced time ÷ adaptive time |
| --- | --- | ---: |
| [Legacy x87](adaptive-x87/rev50/summary.csv) | 10.5145 ms reduced, 5.445 ms adaptive, six wins in six pairs | 1.931 |
| [14 focused x87 tests](adaptive-x87/rev50/focused/summary.csv) | 112 wins in [112 launch pairs across kernels](adaptive-x87/rev50/focused/launches.csv) | 1.232–3.238 |
| [Eight other expressions](adaptive-x87/rev50/variants/summary.csv) | 32 wins in [32 launch pairs across kernels](adaptive-x87/rev50/variants/launches.csv) | 1.185–1.799 |
| [14 x87 tests on CPUs 0, 4 and 6](adaptive-x87/rev50/bound/affinity.csv) | All 42 CPU and kernel medians improved | 1.130–3.284 |
| [Three unsigned wide divides](adaptive-x87/rev50/summary.csv) | All three medians improved | 1.906–16.824 |

The [wider smoke test](adaptive-x87/rev50/cross-check.txt) matched 17 checksums under both settings of the CRT intrinsics switch. The [short transcendental](adaptive-x87/rev50/trans.csv) and [logarithm](adaptive-x87/rev50/log-comparison.csv) probes matched the Ryzen. Many of the reduced build’s arithmetic results or status words differed from the reference. A speed comparison alone would miss those errors.

### OpenTTD 16.0 on the Pixel with revision 50

I repeated the [balanced comparison](adaptive-x87/rev50/openttd/balanced.csv) after the stack fix, using the [same game and reduced DLL](adaptive-x87/rev50/openttd/device-hashes.txt), a fresh deployment and the same shuffle seed and cooldown settings as revision 49. The [trial records](adaptive-x87/rev50/openttd/balanced.jsonl) include the first round. As before, both HEX engines had zero cache hits on the first short leg and thousands on the first long leg. All 78 canonical saves agreed with Linux x86-64. Each of the six engine orders occurred twice in the 12 warmed rounds.

| Engine | Median 20 ticks, s | Median 100,000 ticks, s | Median paired difference, s | Median ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 1.753 | 4.354 | 2.586 | 38,662 |
| Reduced | 2.243 | 6.572 | 4.369 | 22,883 |
| Adaptive, revision 50 | 2.270 | 6.577 | 4.306 | 23,218 |

Subtracting the 20-tick process time from the 100,000-tick time in each pair estimates gameplay time for 99,980 ticks. The median of those differences was 1.44% lower for revision 50. Each DLL won six rounds and the within-round changes ranged from 8.05% faster to 3.20% slower. The full long launch including startup was 5 ms slower at the median. The experiment establishes save agreement on this scenario. It shows no consistent application speed advantage. The separate hardware counter and memory readings below apply only to revision 49.

## Revision 49 validation

On the Pixel 7 Pro, the [legacy x87 benchmark](adaptive-x87/summary.csv) ran in 5.906 ms against 10.3635 ms for the reduced-precision DLL. All 14 focused x87 medians improved in the two-pair run with the default scheduler and on each of three sampled CPUs. All 14 also improved in a [separate eight-pair run](adaptive-x87/focused/summary.csv). The candidate matched native x86 results and status on those probes. All eight [additional expression shapes](adaptive-x87/variants/summary.csv) improved, including the two that previously missed parity. Changing the addend ran 1.665× as fast and switching precision ran 1.552× as fast. The [balanced OpenTTD run](adaptive-x87/openttd/balanced.csv) split six wins each and the adaptive median was 0.13% slower. The kernel results do not establish application-wide parity.

The host was an AMD Ryzen 9 3900X. [Native unit tests](../crates/hex-charm/src/v2/x87/tests.rs) compared 147,456 arithmetic cases and 81,920 conversions with hardware, including all three precision settings for arithmetic, four rounding modes, special encodings, ties and range boundaries. They compare result bits, six exception flags and C1, with exceptions masked. The native OMEN trampoline independently saves and restores the host FPU, captures live ten-byte registers and checks full tags. The comparison includes the native opcode, pointers and selectors. Ordinary tests ignore empty payloads. An additional 144 tests initialise all slots and compare the full FNSAVE bytes after the denormal probes, including popped registers.

All six [host gates](../COORDINATION.md) passed. The [host results](adaptive-x87/host.txt) identify the base commit and measured DLL. There were 89 workspace tests. OMEN reported zero mismatches in 73,547 case executions across configurations, including 39,615 extension cases. These counts include repeated cases and instructions outside x87. The ARM64 worker ran under QEMU against native x86-64. Disassembly checked 21,845,505 generated instructions. DLL verification checked 79 ARM64EC objects and 20 exports. Both Wine bridges passed with their separate trace-enabled DLL. The guest comparisons used the release DLL after verifying its hash. Both hashes appear in the host results. The 2 MiB cache stress test reclaimed 18 slabs and 955,783 blocks.

The [delayed exception probe](../crates/hex-rune/tests/x87-pending.c) runs identical x87 sequences using Linux SIGFPE on the Ryzen and Windows vectored exception handling under HEX. It checks the waiting RIP, the original instruction label, its encoded opcode, the address of the actual data object, the pre-trap status and the Windows status code where applicable. Each binary checks its own addresses before reporting, including 32-bit truncation for FLDENV. It records the control and status words, abridged tags, live ST(0) bits and destination memory. The [15 native records](adaptive-x87/pending-native.txt) matched both QEMU and [the handset](adaptive-x87/pending-device.txt). The [12 recovery tests](../crates/hex-rune/tests/x87-fault.S) cover invalid addresses, positive zero, interrupted signed arithmetic, upward rounding of a denormal before a failed store, a pending exception before a bad address, a restore across a protected page, invalid MXCSR and a misaligned save. The checks include a faulty arithmetic operand, a failed store following a division with sticky PE and a stack-relative FLDCW that exposes pending PE before an inaccessible operand in a balanced sum. See the handset's [exception sequence](adaptive-x87/exceptions.txt) and [counts](adaptive-x87/faults.txt).

The [Wine replay](../scripts/verify-x87-wine.sh) uses a new prefix and verifies the DLL copied into it. It checks the [loader trace and results](adaptive-x87/wine-replay.txt) for each fixture, including the two sets of timed arithmetic probes with timing fields removed.

An earlier DLL returned zeroes in all 15 cases. The [original native](adaptive-x87/prior-metadata-native.txt) and [original translated](adaptive-x87/prior-metadata-hex.txt) diagnostics only recorded pointer presence. The current probe checks exact addresses in every run and writes the opcode alongside each result.

The Windows probe uses the Windows CRT for formatted output. A separate MinGW formatted-output reproducer without x87 reached an unreadable guest instruction address under both DLLs. That issue remains open, and the probe does not qualify the MinGW formatter.

An additional AArch64 test initially crashed because the existing contended XADD harness passed a null thread context to the entry shim. Giving each worker its own context fixed the fixture. Both the atomic and chaining tests then passed under QEMU.

### Partial remainder and operand exceptions

The [native register test](../crates/hex-charm/src/v2/x87/tests.rs) executes FPREM, FPREM1, FSCALE and FXTRACT on the Ryzen. For each instruction it checks 4,096 operand pairs per precision and rounding combination, including a 22 by 22 cross product of edge values. The comparison reads the ten-byte contents of ST(0) and ST(1), exception flags, stack fault and condition codes directly from FXSAVE. It checks a single reduction, including the value left behind while C2 is set. Partial reductions can differ by CPU model.

This test exposed 302 discrepancies for each remainder instruction. An infinite dividend or a zero divisor takes precedence over the denormal operand flag. The correction removes only the tentative DE for this instruction. It leaves earlier sticky flags in place. Also, if the integer bit is set with a zero biased exponent, the dividend has the same value as a normal number with biased exponent one. Even when the quotient is zero the Ryzen returns the normal encoding. [HEX](../crates/hex-charm/src/v2/x87/number.rs) now does this before taking either early return. All 196,608 comparisons passed after both changes.

The [independent Win64 fixture](../crates/hex-rune/tests/x87-reduce.c) also executes sequences of three FPREM or FPREM1 instructions. It includes 24 edge values, a different pseudorandom stream and a range of exponent gaps that force partial reductions. The test captures both logical registers, CW, SW and abridged physical tags. Under Wine with QEMU, [revision 48](adaptive-x87/reduce-comparison.csv) differed on 2,112 of 147,456 records. The new [Pixel run](adaptive-x87/reduce-loaders.txt) and Wine replay matched all [native bytes](adaptive-x87/reduce-hashes.txt) on revision 49.

### Register payloads and page boundaries

The [balanced expression probe](../crates/hex-rune/tests/x87-pairs.c) records the stored binary64 result, CW, SW, full tags, the ten bytes in physical slots 6 and 7 after the pop, and MXCSR. It exercises a standalone sum, a precision change with sticky PE, a five-step product recurrence, a product with a disjoint destination, a loop alternating PC=24 and PC=53, and a loop selecting a new addend. The [six bands](adaptive-x87/pair-counts.csv) each contain 32,768 records. All 196,608 matched the Ryzen byte for byte on the [Pixel](adaptive-x87/pair-loaders.txt) and under Wine with QEMU. The [stream hashes](adaptive-x87/pair-hashes.txt) cover all 38 bytes per result.

**Legacy encodings.** A [decoder sweep](../crates/hex-charm/src/v2/x87/tests.rs) enumerates every ModR/M byte for D8 through DF under twelve prefix choices. It checks that RUNE v2 translates every valid instruction and rejects the invalid forms. The choices include the default, operand and address overrides, two REX bytes, FS, GS, combined size overrides, F2, F3, CS and LOCK. With the current iced-x86 decoder, 20,460 cases were valid and 4,116 were invalid. This checks acceptance. It does not execute all those cases or cover every addressing combination.

Revision 47 lets the x87 emitter handle prefixed instructions that previously fell through to SPELL during preflight. On the Ryzen, DB E0, DB E1 and DB E4 leave the previous instruction fields alone and do not trigger a pending exception. D9 D8 through D9 DF wait and keep their own opcode. Treating them exactly like FSTP failed 40 native comparisons. With an empty ST(0), these encodings advance TOP without raising a stack fault or replacing the destination. HEX now handles this explicitly. The final 485 additional OMEN cases exercise these instructions and prefixes with different depths, empty sources and freed destinations. A [Win64 test](../crates/hex-rune/tests/x87-legacy.c) checks 72 images with FS and GS prefixes, covering all nine stack depths and all eight destinations. The [handset](adaptive-x87/legacy-loaders.txt) and QEMU matched the [native stream](adaptive-x87/legacy-hashes.txt). The legacy encodings reflect this specific Ryzen profile.

**MMX transitions.** A Ryzen probe with TOP=6 showed that EMMS returns TOP to zero as it empties all slots. HEX previously kept TOP=6. MMX transfers also reset TOP, make all eight slots non-empty and preserve the condition codes. A write to an MMX register sets its sign and exponent to all ones. Revision 46 handles EMMS, MOVD and MOVQ with MMX operands, MOVQ2DQ and MOVDQ2Q. Guest memory accesses precede the stack transition. HEX uses the physical slot number and reconstructs full tags from the resulting payloads. It leaves the last x87 instruction metadata alone.

OMEN compares 224 transfer sequences with the Ryzen, including XMM15, register and memory transfers and a final EMMS on half the cases. The [Win64 probe](../crates/hex-rune/tests/x87-mmx.c) checks 4,096 records of 110 bytes each, covering all eight starting stack positions, all eight payloads, the control word, status, tags, a 128-bit lane and a stored 64-bit result. The [Pixel](adaptive-x87/mmx-loaders.txt) and QEMU [streams](adaptive-x87/mmx-hashes.txt) matched native execution. This comparison covers transfers and EMMS. Other packed MMX operations need separate qualification.

The [page probe](../crates/hex-rune/tests/x87-split.c) moves an operand across a page boundary one byte at a time, or 16 bytes at a time for aligned FX images. It checks the faulting instruction, fault count, status word, access type, exact address and whether any byte on the writable side changed. It covers an inaccessible second page for loads and stores, plus a read-only second page for stores. Under Wine with QEMU, [revision 43](adaptive-x87/split-v43.csv) differed from the [Ryzen](adaptive-x87/split-native.csv) in 796 of 868 records. For example, with eight writable bytes left, FSTP m80 modified all eight before taking a fault. The Ryzen left them unchanged.

Revision 44 checks write permission before a split store using a byte-wide atomic addition of zero, or an exclusive load and store of the same byte on hosts without LSE. The Wine handler reports a fault in the exclusive load as a guest write. These checks target ordinary RAM with stable permissions. They can still trigger copy-on-write or device side effects. They cannot prevent a second thread from changing mappings during the store. FX instructions check byte 511 even though the register data ends at byte 415. Legacy saves and restores check their first word before the last byte. The restore path stages each byte once and commits only after the entire image is readable.

All 868 records matched on the [Pixel](adaptive-x87/split-loaders.txt) and under Wine with QEMU. A separate test build forced the exclusive loop under QEMU and matched all 868 as well. The [hashes](adaptive-x87/split-hashes.txt) distinguish the normal build, forced build and earlier failing run.

The [writable page probe](../crates/hex-rune/tests/x87-writable.c) also exercises successful stores and restores. It verifies the control word, status, recovered ten-byte value, surrounding bytes and the unused FX tail. All 303 placements passed on the Ryzen, the [Pixel](adaptive-x87/writable-loaders.txt) and under Wine with QEMU. The [binary and output hashes](adaptive-x87/writable-hashes.txt) cover those runs.

### Physical measurements

The [runner](../scripts/bench-x87.sh) uses a USB Pixel 7 Pro running Android 17, the provisioned TRIWIZARD loader, isolated temporary Wine files and the two verified release DLLs. It checks the pushed hashes, traces one load per build, requires HEX engine 2 on every launch and rejects FEX. The original run with long DLL names selected FEX and was discarded. A separate host experiment with a shared Wine prefix loaded a different DLL and was also excluded. Host bridge tests used a dedicated prefix.

The existing x87 workload repeats 400,000 iterations and checks `000000000007a42d`. It ran in six alternating AB/BA pairs after the two loader checks. [Additional probes](../crates/hex-rune/tests/x87-bench.c) perform 100,000 iterations per sample and compare with the same inline assembly compiled on the Ryzen. Each build had two probe launches with one warm-up and five timed trials apiece. Ten trials share two processes, so they are correlated. All warm-ups are retained in the raw data and excluded from medians. Timings cover the kernels. There is no CPU affinity, PMU, sustained thermal, energy or memory qualification here.

The [measurements](adaptive-x87/summary.csv) give median milliseconds and the ratio of reduced to adaptive times. Ratios above one favour the candidate. The [raw samples](adaptive-x87/samples.txt), [native references](adaptive-x87/native.txt), [binary hashes](adaptive-x87/hashes.txt), [loader traces](adaptive-x87/loaders.txt), [device description](adaptive-x87/device.txt) and [battery readings in tenths of a degree Celsius](adaptive-x87/battery.txt) are included. Battery temperature does not establish CPU temperature or clock rate.

The candidate matched native output for all 14 x87 probes and all three unsigned division probes, including warm-ups. The reduced DLL produced different result bits on `round24`, `directed64`, `fallback64`, `opposite64` and `subnormalUp53`. It missed status on these five and on `inexact53`, `tiny64`, `wide53`, `truncate53`, `subnormal53` and `mixed64`.

* **Legacy workload** took 5.906 ms against 10.3635 ms. The candidate won 6 of 6 pairs, with a ratio of medians of 1.755×. The focused square and root loop took 0.42535 ms against 1.353 ms.
* **Focused arithmetic** had lower pooled candidate medians on all 14 x87 probes. PC=64 addition took 0.428 ms against 0.5244 ms and inexact PC=53 addition took 0.4274 ms against 0.52675 ms. The mixed PC=64 sequence took 0.4208 ms against 1.344 ms.
* **Directed rounding** towards zero at PC=53 took 0.42745 ms against 1.3243 ms. At PC=64, adding a negative step to a positive accumulator took 0.42475 ms against 1.3243 ms. The loop named `fallback64` crosses zero and then mostly adds two negative numbers. Repeated upward rounding of a denormal took 0.4243 ms against 1.32485 ms.
* **Unsigned division** took 1.27305 ms against 21.1894 ms for a 30-bit divisor, 1.8657 ms against 21.16295 ms for a 33-bit divisor and 9.09245 ms against 17.3567 ms for a 64-bit divisor. These ratios of 16.645×, 11.343× and 1.909× apply to a dependent quotient and remainder chain.

The [launch pairs](adaptive-x87/launches.csv) favoured the candidate in 28 of 28 x87 comparisons. These arithmetic loops use a constant step and a private stack frame. The first helper call is amortised across 100,000 iterations. Short loops, a live x87 stack and other expression shapes can cost more. These measurements cannot establish parity across applications.

### Longer run with the default scheduler

The protocol includes a further eight alternating AB/BA pairs to check the smallest timing differences. The [longer run](adaptive-x87/focused/summary.csv) used the [same two DLLs](adaptive-x87/focused/hashes.txt), [confirmed both loads every pair](adaptive-x87/focused/loaders.txt) and ran only the focused executable. Each launch contributed five timed trials after a warm-up. All candidate results agreed with the [native reference](adaptive-x87/focused/native.txt). The [raw samples](adaptive-x87/focused/samples.txt) and [battery readings](adaptive-x87/focused/battery.txt) remain separate from the original run.

The candidate had lower pooled medians on 14 of 14 x87 probes. The [individual launch medians](adaptive-x87/focused/launches.csv) favoured the candidate in 112 of 112 x87 comparisons. PC=64 addition measured 0.429 ms against 0.52675 ms overall. Inexact PC=53 addition measured 0.42735 ms against 0.5265 ms. The variation between launches limits any estimate of the size of a small speed-up.

### Alternative expression shapes

The [additional kernels](../crates/hex-rune/tests/x87-variants.c) use 100,000 iterations, four alternating AB/BA pairs with the default scheduler and five measurements after warm-up per launch. The [native reference](adaptive-x87/variants/native.txt), [samples](adaptive-x87/variants/samples.txt), [loader traces](adaptive-x87/variants/loaders.txt), [hashes](adaptive-x87/variants/hashes.txt) and [battery readings](adaptive-x87/variants/battery.txt) belong to this separate run.

All eight [revision 40 medians](adaptive-x87/variants-v40.csv) were slower than the reduced engine. [Revision 41](adaptive-x87/variants-v41.csv) improved on the reduced engine in five tests and [revision 43](adaptive-x87/variants-v43.csv) in six. [Revision 44](adaptive-x87/variants-v44.csv) still fell behind when the addend or precision changed. [Revision 45](adaptive-x87/variants-v45.csv) improved all eight, as did [revision 46](adaptive-x87/variants-v46.csv), [revision 47](adaptive-x87/variants-v47.csv), [revision 48](adaptive-x87/variants-v48.csv) and the [current build](adaptive-x87/variants/summary.csv). The candidate was faster in 32 of 32 [launch comparisons](adaptive-x87/variants/launches.csv). All candidate results and status words agreed with the Ryzen under QEMU and on the Pixel. The reduced DLL lost the precision flag on multiply, divide, root, live addition and precision switching. It also returned different result bits on the last two.

| Kernel | Revision 44, ms | Revision 49, ms | Reduced, ms | Reduced time ÷ revision 49 |
| --- | ---: | ---: | ---: | ---: |
| multiply53 | 0.52860 | 0.53115 | 0.67070 | 1.263× |
| memoryAdd53 | 0.75710 | 0.76175 | 1.18340 | 1.554× |
| memorySub53 | 0.74600 | 0.76380 | 1.16820 | 1.529× |
| memoryDiv53 | 1.24510 | 1.23605 | 1.58955 | 1.286× |
| root53 | 0.54870 | 0.55085 | 0.81050 | 1.471× |
| liveAdd64 | 0.23255 | 0.23395 | 0.34110 | 1.458× |
| changing53 | 0.73095 | 0.36400 | 0.60590 | 1.665× |
| switchPC | 0.86185 | 0.40940 | 0.63520 | 1.552× |

The reduced column comes from the revision 49 run. Revisions ran separately. The changing-addend loop now reuses the empty-stack check and final metadata. The precision-switching loop reuses a checked increment while still selecting the rounding rule from each new control word.

A [separate experiment](adaptive-x87/variants-experiment/summary.csv) restricted the two inputs to a single 27-exponent interval and tried computing only the increment for factors between one and two. The [experimental DLL](adaptive-x87/variants-experiment/binaries.txt) passed the eight result and status checks. With [four launch pairs](adaptive-x87/variants-experiment/launches.csv), precision switching still took 1.070 ms against 0.605 ms, multiplication took 0.831 ms against 0.620 ms and changing the addend took 0.749 ms against 0.583 ms. The tighter guards would also send more ordinary inputs to the helper. Revision 43 retained the broader paths for misses and replaced the multiplication experiment with checked prediction. The experiment used different launches, so small timing differences between prototypes are inconclusive.

### CPU affinity on the Pixel

The separate [affinity run](adaptive-x87/affinity/affinity.csv) used the same [pair of DLLs](adaptive-x87/affinity/hashes.txt) with two launches per build in AB/BA order on each of CPUs 0, 4 and 6. These are representatives of the three reported maximum frequency groups. Each launch included a warm-up and five measurements. The [raw trials](adaptive-x87/affinity/affinity.txt) include the warm-ups. HEX checked the [loader traces](adaptive-x87/affinity/loaders.txt) and compared every candidate output with the [native reference](adaptive-x87/affinity/native.txt). The [mask log](adaptive-x87/affinity/masks.txt) records CPU, launch pair, engine, maximum frequency in kHz, matching observations and total observations. The polling script sampled the main thread's allowed CPUs after exec. All 328 observations matched the requested mask. The script did not lock clocks or continuously track thread placement. An earlier run interleaved polling messages and guest output, so the runner now collects them separately. The affected run was discarded.

All 14 x87 probes had lower median times with the candidate on each sampled CPU. The ratios ranged from 1.302× to 2.432× on CPU 0, 1.137× to 3.316× on CPU 4 and 1.234× to 3.254× on CPU 6. All three unsigned division probes improved on each CPU. These runs measure the combined effect of the new guards, register scheduling, fault records and carry handling. They cannot isolate the contribution of each change.

### Wider workload checks

The same Pixel ran the two TRIWIZARD x86-64 workload executables under both DLLs with `HEX_CRT_INTRINSICS=1` and `0`. All [17 kernel checksums](adaptive-x87/cross-check.txt) matched across the four configurations. The first two columns identify the DLL and requested setting. The runner checked the [DLL loads](adaptive-x87/cross-loaders.txt), engine and [binary hashes](adaptive-x87/cross-hashes.txt). This comparison uses the reduced DLL as a reference. It does not establish equivalence to native x86 for those workloads. There was one launch per executable and configuration, so use the timings only as diagnostics.

### OpenTTD 16.0 on the Pixel with revision 49

The [TRIWIZARD comparison](adaptive-x87/openttd/trials.csv) uses the Win64 game under each DLL and the ARM64 game under Wine on the same phone. A separate Linux x86-64 reference ran the same busy network. The [deployed hashes](adaptive-x87/openttd/device-hashes.txt) identify the two DLLs, the Win64 executable and the save fixture. The independent 100,000-tick reference SHA-256 was `2195e19eb756b5693f5fabec7e5c719d42e50daff0e7e9342cfd2f03aab02a7e`. The comparison uses TRIWIZARD’s canonical save representation. This is a whole-application regression check. There is no measurement of the fraction of game time spent in x87.

I used a temporary copy of [TRIWIZARD at 76a51ed](https://github.com/kaosjammo/triwizard/tree/76a51ed0b7633db99edb5da159645805e054a76f) with a [local patch](adaptive-x87/openttd/lab.patch) to isolate the device directory, add a separate reduced-precision engine and limit the schedule to the three relevant engines. The save oracle, timing, shuffle, counter readers and loader checks were unchanged. The first attempt used an inconsistent directory in the Wine helper. All three startup probes failed and no timing from that attempt is included. After fixing the directory, the loader, configuration checks and game probes passed. Each engine had its own Wine prefix. The two HEX builds used RUNE v2 with the normal barriers and with profiling and hot mode disabled for timing.

Each scheduled comparison measures 20 ticks and 100,000 ticks in separate processes. Subtracting the short time estimates the cost of 99,980 ticks. The first round had zero GRIMOIRE hits on the short run for both HEX builds, then thousands on the long run. That mismatch biases the difference downwards. Both sets of results retain the first round but exclude it from warmed medians. All later HEX samples had cache hits. Each trial waited for a battery temperature of at most 36 °C and a reported SoC temperature, when available, of at most 46 °C. This does not fix CPU frequency.

The five-round forensics run gave the reduced build a median of 4.387 s for the paired difference and the adaptive build 4.435 s. Adaptive was 1.1% slower and won two of four warmed comparisons. The small margin and uneven order motivated a [longer comparison](adaptive-x87/openttd/balanced.csv). Before timing it, I selected shuffle seed 596 so that each of two blocks of six warmed rounds contained every permutation of the three engines once.

The medians below use the 12 warmed rounds. The difference and throughput columns are medians of per-round measurements. They cannot be reconstructed by subtracting the other two medians.

| Engine | 20 ticks, s | 100,000 ticks, s | Paired difference, s | Ticks/s |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 1.737 | 4.300 | 2.561 | 39,034 |
| Reduced | 2.223 | 6.594 | 4.382 | 22,815 |
| Adaptive, revision 49 | 2.236 | 6.576 | 4.388 | 22,786 |

Revision 49 took 0.13% longer by the ratio of the paired medians. Each DLL won six rounds. Within individual rounds the adaptive time ranged from 4.36% shorter to 7.52% longer. The spread is much larger than the median difference. These results show no clear winner and do not establish statistical equivalence. All 108 timed saves across both comparisons matched the reference for their tick count, including the first rounds.

The [separate diagnostics](adaptive-x87/openttd/counters.json) include both short and long user-mode counter readings from the three-event simpleperf group. This group showed no multiplexing percentage. Values below subtract the short reading from the long reading for the same engine. The last column is proportional set size from another launch at the 100,000-tick exit save, in MiB.

| Engine | Cycles, billions | Instructions, billions | Backend stall cycles, billions | Exit PSS, MiB |
| --- | ---: | ---: | ---: | ---: |
| Native ARM64 | 7.293 | 15.075 | 1.578 | 159.23 |
| Reduced | 12.749 | 30.839 | 2.411 | 180.43 |
| Adaptive | 12.403 | 30.590 | 2.257 | 180.86 |

The adaptive build used 2.7% fewer cycles and 0.8% fewer instructions than the reduced build in this diagnostic pair. The exit snapshot grew by 440 KiB. One counter pair cannot establish a repeatable change. Exit PSS is a snapshot, and the USB connection prevents a discharge-based energy comparison. The 35 diagnostic saves also matched the canonical references.

The [first](adaptive-x87/openttd/trials.jsonl) and [balanced](adaptive-x87/openttd/balanced.jsonl) record extracts retain both leg times, loader hashes, binary and fixture hashes, checksums and cache hits. They omit the full device telemetry. The [validator](../scripts/summarise-x87-openttd.py) checks the hashes, exit codes, settings, complete rounds, launch order and paired rates.

## Native transcendental research

The [standalone experiment](../crates/hex-omen/transcendental-reference.c) compares hardware results on the Ryzen with system MPFR 4.2.2. HEX does not link to MPFR. The experiment uses 2,048 seeded binary64 inputs per instruction, exponent band and rounding mode. FLD widens them to binary80. The logarithm and arctangent tests use a second operand of two. The four rounding modes are nearest, down, up and towards zero, numbered 0 to 3. These are native measurements and numerical hypotheses, separate from the HEX comparisons.

* Across [131,072 cases](adaptive-x87/transcendentals.csv), switching precision control from 64 to 53 or 24 changed neither the ten-byte outputs nor the sampled exception flags, C1 and C2. FSINCOS produced the same result bytes as separate FSIN and FCOS for every sample. A shared reduction routine is a promising implementation path.
* On the two large angle bands (binary exponents 20 and 58), correctly rounded mathematical results differed from the hardware on all 65,536 cases. A [sweep](adaptive-x87/period.csv) on a separate set of 512 positive angles compared π/2 rounded down and up at 60 through 84 bits. The value `0x1.921fb54442d184698p+0` matched 505 sines. The same constant results from rounding down at 66 through 69 bits. This is evidence about the constant, without identifying the internal hardware width.
* The candidate reducer expresses angles in units of 2⁻⁶⁵ and uses an unsigned 128-bit division by `0x3243f6a8885a308d3`. The experiment checks the remainder and quadrant against MPFR, restores the quadrant at 256 bits and evaluates the function at 64 bits. The two large bands then had 1,182 differences. Across all 98,304 trigonometric cases, differences fell from 66,477 to 1,816. The remaining discrepancies include 244 sine, 318 cosine, 698 tangent and 556 paired results. F2XM1, FPATAN, FYL2X and FYL2XP1 together differed on 993 of 32,768 correctly rounded reference cases.

### Can one constant reproduce tiny F2XM1 results?

A [native experiment](adaptive-x87/tiny-exp.csv) rejects a single rounded multiplication by any fixed approximation of ln(2) on this Ryzen. For each of three exponents, 8,192 positive inputs use the same seeded significands. Each output exponent is one below the input exponent. With input and output significands m and t, downward rounding bounds the multiplier below by t/(2m), while upward rounding bounds it above by the same ratio. The largest lower bound exceeds the smallest upper bound at all three exponents. The experiment compares the integer cross-products exactly and reports both witnesses. In each direction and exponent, 166 results differed from MPFR. Changing the ln(2) constant alone cannot resolve this discrepancy. The internal stages remain unknown.

### A two-stage model for tiny F2XM1

The [native probe](../crates/hex-omen/exp-rounding.c) sweeps successive significands at exponent −300. The error rate against a single product nearly doubles partway through the lower output binade. Assuming the rounded internal product changes exponent there, the transition gives an initial estimate of its scale. The [fitting script](../scripts/fit-x87-exp.py) refines the estimate using the frequency spectrum of the rounding differences at five power-of-two strides. It tests 257 nearby integer multipliers against downward and nearest results for 16,384 separate inputs. Each pair of observations gives an interval for a second integer constant. Exactly [one pair](adaptive-x87/exp-fit.csv) survived the interval intersection and exact integer checks in this search.

Both scales are in units of 2⁻⁶⁷. For a positive magnitude x, HEX rounds x times K to 68 significant bits, giving N. For a positive input it rounds C − N/4 to 68 bits, giving D. For a negative input it uses C + N/4. The quotient N/(2D) takes the input sign and the guest rounding mode. This form retains the first relative correction to the linear term and avoids subtraction of two nearly equal values. It models this Ryzen's results. The measurements do not establish its internal algorithm.

The [boundary sweep](adaptive-x87/exp-boundary.csv) uses a different stride and 16,384 inputs per sign, exponent and rounding mode. It checks the significand with arbitrary precision integer arithmetic. All 262,144 results agreed at exponents −35 and −34. At −33 there were 93 discrepancies and at −32 there were 8,701. HEX therefore uses this branch only at normalised exponents of −34 and below. The first implementation of this branch reduced the broader native F2XM1 differences from 453 to 327 and the translated differences from twelve to nine.

### F2XM1 across the remaining defined range

HEX uses the same quotient for larger arguments with two cubic polynomials in the squared magnitude replacing K and C. The symmetry follows from expressing the exponential minus one as twice the hyperbolic tangent of half the scaled argument divided by one minus that tangent. This suggests fitting an odd numerator and an even denominator before the sign correction. It does not determine the precision or coefficients.

To estimate the coefficients, I measured runs of adjacent binary80 significands on the Ryzen. In a narrow enough interval, neighbouring inputs produce the same two rounded scale factors. The first changes appeared at different magnitudes for the two scales. I estimated successive terms by fitting the changes against powers of the squared magnitude, using both signs and native results rounded to nearest and towards zero. At larger magnitudes I allowed each scale to change within a run. Rounding the squared argument, each multiply and each addition separately to 68 bits in Horner order gave the closest fit. In particular, rounding the multiply and addition together changed low bits. The final guest rounding still uses RC. The denominator can fall below one for positive arguments and needs normalising before rounding. The endpoints have separate handling, including the value immediately below one in downward and truncating modes.

The last fit was particularly sensitive. Holding the other coefficients fixed, reversing the rounding intervals narrowed the last numerator coefficient to 262 adjacent significands. The [input filter](../crates/hex-omen/exp-intervals.c) checks two billion deterministic significands in [½, 1). Only 2,169 distinguished the ends of the interval after polynomial evaluation and 519 distinguished them at the final quotient. The [offline refinement](../scripts/fit-x87-exp.py) uses arbitrary precision integers and the native probe to intersect the remaining candidates. [One value survived](adaptive-x87/exp-refinement.csv). This reproduces the final bounded search given the earlier estimates. It does not repeat the exploratory regressions or establish that these are the processor's internal constants. No operand or result table is part of HEX.

The independent `tiny_exp_holdout` and `polynomial_exp_holdout` tests each compare 196,608 results and status words across three precisions and all rounding modes. The first stream includes signed subnormals and values around the two small-argument transitions. The second covers exponents −33 through −1, with extra samples immediately inside ±1. The two streams use different seeds. All 393,216 comparisons passed on the Ryzen. The [same Windows guest](adaptive-x87/exp-loaders.txt) ran on the Pixel and under QEMU. All three [output streams](adaptive-x87/exp-hashes.txt) matched byte for byte. Native builds at GCC optimisation levels zero and two agreed.

The broader sweep now has zero differences across 16,384 F2XM1 cases and the translated fixture has zero across 256. Both checks require exact agreement for F2XM1. Replaying the previous translated fixture triggered the check on its nine known differences. The Pixel's [fixed-input timing](adaptive-x87/exp-timing.csv) for 100,000 F2XM1 sequences rose from 20.47 ms on revision 33 to 47.63 ms on revision 34. Revision 35 brought this down to 31.30 ms and revision 36 measured 31.21 ms. Revision 37 measured 25.75 ms. These were separate runs, without alternating the two research DLLs. The reduced-precision baseline lacks F2XM1, so there is no baseline speed comparison for it.

### Transcendental instructions in the translator

[The integer implementation](../crates/hex-charm/src/v2/x87/number/transcendental.rs) handles FSIN, FCOS, FSINCOS and FPTAN. It uses the measured period and reduces once to the nearest quadrant. A separate exponent preserves very small residuals. The final pack uses 64 significand bits at every PC. A masked stack overflow takes precedence over range rejection for the two pushing instructions. Finite magnitudes of at least 2⁶³ otherwise set C2 without changing TOP or the argument.

### Sine and cosine rounding

For small positive r the corrections r − sin(r) and 1 − cos(r) are much smaller than the results. I applied native downward and nearest rounding to constrain each correction between successive half steps. Dividing out r³ or r² gives a function of z = r². Starting from the factorial coefficients, I fitted a polynomial in z to these intervals. I used a Chebyshev basis to keep the numerical fit stable and then reversed the proposed internal rounding steps one term at a time. I retained inputs that distinguished nearby candidate coefficients. Several choices for the high-order terms still satisfy the observations.

Revision 36 rounds the square and cube to 68 significant bits. For sine it multiplies the rounded cube by a seven-term alternating polynomial in the square. For cosine it multiplies the rounded square by an eight-term alternating polynomial. Each internal multiplication and subtraction rounds to nearest even. HEX preserves the final subtraction from r or 1 until guest rounding. The Ryzen signals precision on non-zero in-range inputs even when this last subtraction happens to be exact. FSINCOS takes C1 from the sine result.

The [independent rational check](../scripts/check-x87-sincos.py) re-evaluates the candidate using Python fractions. It tests 8,192 regularly spaced inputs and four sensitive examples. Across these [8,196 inputs](adaptive-x87/sincos-sensitivity.csv) the cube-first order matched all tested native significands. Multiplying the polynomial by the square first missed 13 and multiplying by r first missed 15. The sensitive inputs distinguish changes of one unit in either direction in each of the first three coefficients of each polynomial with the remaining terms fixed. This check tests the fit and order of operations. It does not reproduce the exploratory search or establish the processor's internal design.

The broader profile fell from 463 differences to zero across 61,440 sine, cosine and combined cases. The short translated fixture fell from six differences to zero across 960. Both tests now require exact agreement for all three instructions. A separate [stream](../crates/hex-omen/sincos-rounding.c) tests all three instructions on each of 196,608 inputs across all three precision settings and four rounding modes. This includes both sides of π/4, π/2 and π, large angles, subnormals and tiny arguments. The helper matched the Ryzen on all 589,824 instruction executions. The native build and the [translated guest](adaptive-x87/sincos-loaders.txt) under QEMU and on the Pixel returned [identical streams](adaptive-x87/sincos-hashes.txt) of result bytes and status words.

Revision 36 introduced a cost on the Pixel. In separate [fixed-input runs](adaptive-x87/sincos-timing.csv) of 100,000 sequences, FSIN went from 18.64 to 33.46 ms, FCOS from 16.58 to 33.64 ms and FSINCOS from 27.00 to 57.72 ms. The reduced DLL lacks these instructions. Revision 37 reduced these times to 28.35, 27.62 and 46.86 ms respectively. All three still take longer than in revision 35, which failed some rounding checks.

### Tiny tangent

Tiny tangents on this Ryzen sometimes round below the argument even for positive inputs. The [scale experiment](../crates/hex-omen/tiny-tangent.c) uses upward and downward rounding at exponent −300. A single extra input bit reveals the direction of a residual. Assuming a rounded scaled product followed by division by the same scale, those directions suggest the low 63 bits of the scale. Searching candidate widths 64 through 72 with full GMP integer products found [one fit to 50,000 directions](adaptive-x87/tiny-tangent.csv). For input exponents below −34, HEX uses only the dropped bits and a carry threshold to predict that direction. This is an empirical model. The hardware algorithm is unknown.

### Recovering the tangent rounding intervals

For the remaining range I used positive binary80 arguments below π/4 and measured the downward and nearest results on the Ryzen. The common multiplier from the tiny sweep provided a scale for both numerator and denominator. Runs of adjacent significands revealed when each rounded scale changed. Fitting those changes against powers of the squared argument gave initial estimates for two fourth-degree polynomials. I then varied the lower coefficients, retaining inputs where the two possible scales led to different quotient bits. The final search used integer rounding boundaries, including ties to even.

For residual magnitude r, HEX rounds z = r² to 68 significant bits and evaluates P(z) and Q(z) by Horner's rule with alternating signs. It rounds each multiply and subtraction separately to 68 bits. It multiplies r by P and rounds once more. In even quadrants it divides this product by Q. In odd quadrants it reverses the division. Only the final pack uses guest rounding. This also reproduces ±1 without the previous constant-specific shortcut.

The [independent rational check](../scripts/check-x87-tangent.py) includes [16 distinguishing inputs](adaptive-x87/tangent-terms.csv). With all other terms held fixed, changing each signed non-constant coefficient by one unit in either direction at its stated scale would disagree with the Ryzen. These inputs test local sensitivity. They do not establish global uniqueness or reveal the actual processor algorithm.

The native sweep fell from 464 differences to zero across 20,480 FPTAN cases. The translated fixture fell from four to zero across 320. Both now require exact agreement. A separate [196,608-case stream](../crates/hex-omen/tangent-rounding.c) covers all three precisions and four rounding modes, including neighbours of π/4, π/2 and π, large arguments, subnormals and the transition at exponent −34. The Rust helper matched native results, both stack values and the status word. The [Windows guest](adaptive-x87/tangent-loaders.txt) produced [identical output](adaptive-x87/tangent-hashes.txt) on the Pixel and under QEMU. The [fixed-input Pixel timing](adaptive-x87/tangent-timing.csv) fell from 45.21 ms to 40.30 ms per 100,000 sequences from revision 34 to 35. Revisions 36 and 37 measured 40.05 and 33.20 ms respectively in separate runs. The reduced DLL does not implement FPTAN.

### Exact division in the transcendental helpers

Revision 35 forms up to 31 quotient bits per step using a 64-bit division. A normalised divisor d has its leading bit at position 126. With h = floor(d / 2⁹⁴), the truncated divisor h × 2⁹⁴ gives an upper estimate for each quotient digit. Since the incoming remainder is less than d, the excess before taking the floor is less than 2³¹ / h ≤ ½. One subtraction and a possible correction therefore recover the exact remainder. The signed difference lies strictly between −d and d, so wrapping the intermediate products to 128 bits preserves the sign. The final sticky bit still records any remaining fraction.

The bitwise reference test checks five widths on 65,536 generated pairs and boundary cases including an overestimate. This makes the division exact for its supplied operands. Errors in the approximation that produced those operands can still affect guest rounding.

### Multiplication at 68 bits

With at most 68 significant bits per operand, the product needs at most 136 bits. Revision 37 splits off the low 64-bit limb of each operand, combines the three high partial products with the carry from the low product and extracts the guard bit at position 66 or 67. The remaining low bits distinguish exact ties. One final increment can carry into the exponent. The polynomial evaluator also uses the known range of each sum to adjust the exponent by at most one place. A differential test checks one million generated pairs plus boundaries and ties against the full product and general normalisation. This optimisation only applies where both inputs are already on the 68-bit grid.

### FPATAN across the quadrants

The [native probe](../crates/hex-omen/atan-rounding.c) measures the angle of (x, y) before a narrowing store. Very unequal magnitudes distinguish two internal roundings. First divide the smaller magnitude by the larger and round the ratio r to 68 bits. For a first-quadrant result with |y| ≤ |x|, pack the reduced angle directly. Otherwise round the reduced angle once to 68 bits and combine it with π/2 or π rounded to the same precision. The choice of addition or subtraction follows the quadrant. The final sign follows y. The exponent remains separate even when the ratio is smaller than binary80 can represent.

For 0 ≤ r ≤ 1, write z = r² and F(z) = (r − atan r)/r³, with F(0) = 1/3. The [earlier fit](../scripts/fit-x87-atan.py) used 196,608 downward and nearest measurements and approximated F by a polynomial with 27 coefficients. Even a small real error matters when the ideal result and the processor's intermediate lie on opposite sides of a rounding boundary.

**Model from hardware observations.** A Padé approximation to that polynomial suggested testing a quotient of two degree-seven polynomials. To distinguish possible rounding stages, I sampled adjacent binary80 ratios around 70 centres between 0.30 and 1. I compared the direction of the residual with the variation expected as each successive Horner accumulator crossed a rounding boundary. The rates and phases of those changes constrained the higher coefficients. A second experiment used two million random input ratios. The downward result gives a one-step interval and the nearest result identifies the half containing the intermediate, subject to the nearest-even tie rule. Inverting these constraints through the multiplication and division favoured multiplying before dividing. I then selected additional ratios where competing coefficient estimates predicted different rounded outputs and measured them on the Ryzen. This is a model of the observed behaviour. It does not establish how the processor implements FPATAN internally.

Revision 39 uses positive P and Q with Q monic. R denotes nearest-even rounding to 68 significant bits. The [implementation](../crates/hex-charm/src/v2/x87/number/transcendental.rs) computes z = R(r × r) and u = R(z × r). Each Horner step computes R(coefficient + R(z × accumulator)). The correction is R(R(u × P(z)) / Q(z)). The subtraction from r retains the low bits until the quadrant is known. For r below 2⁻³⁵ only the direction of the correction is needed.

**Independent checks.** A [rational re-evaluation](../scripts/check-x87-atan.py) takes six ratios from the coefficient selection experiment. Changing any one fitted coefficient by one step, upwards or downwards, disagrees with [at least one native observation](adaptive-x87/atan-sensitivity.csv). This local check holds the other coefficients fixed. It cannot rule out simultaneous changes.

A separate [exact bound](../scripts/bound-x87-atan.py) uses F(z) = ∫₀¹ u²/(1 + zu²) du. Expanding the reciprocal with geometric ratio (1 − zu²)/2 gives a degree-84 approximation with remainder at most 2⁻⁸⁵/3. Express z(F₈₄Q − P) and Q in the same Bernstein basis. Every denominator coefficient is positive, so their ratio is a weighted average of the coefficient ratios. Including the tail gives [absolute angle error below r × 2⁻⁶⁸](adaptive-x87/atan-bound.csv) for the real rational function on the entire interval. This excludes ratio formation, finite arithmetic, quadrant reconstruction and guest rounding.

**Comparison with native x86.** The [original stream](adaptive-x87/atan-comparison.csv) uses 131,072 inputs per group. Groups 0 to 3 use equal exponents, nearby exponents, a wider gap and the full normal exponent range. Groups 4 to 6 exercise two subnormals, a subnormal y and a subnormal x. Group 7 uses close significands at the same exponent. The [early helper](adaptive-x87/atan-prior.csv) differed on 15,661 inputs. [Revision 38](adaptive-x87/atan-v38.csv) differed on 2,854 inputs, with 1,964 value differences and 1,802 C1 differences. These counts overlap.

The [second stream](adaptive-x87/atan-boundaries-comparison.csv) uses a new seed and swaps operands. Its eight groups cover near equality, neighbours across a power of two, division by one, the small-ratio shortcut, the minimum normal exponent, ratios near the minimum subnormal, the maximum normal exponent and mixed normal and subnormal inputs. Both streams cover every sign combination, the three precision settings and all four rounding modes. Each is separate from the fitting data.

The Rust helper, the Windows guest under QEMU and the guest on the Pixel matched the Ryzen on all 2,097,152 inputs, including the full status word. The [first](adaptive-x87/atan-hashes.txt) and [second](adaptive-x87/atan-boundaries-hashes.txt) streams have separate digests and [loader](adaptive-x87/atan-loaders.txt) [records](adaptive-x87/atan-boundaries-loaders.txt). Both comparisons now require exact agreement. A separate native edge test combines 28 operands in both positions, including pseudo-denormals, unsupported encodings, signed zeros and NaN payload ties. It checks FPATAN, FYL2X and FYL2XP1 in every rounding mode.

**Cost.** The [fixed-input measurement](adaptive-x87/sincos-timing.csv) for 100,000 FPATAN sequences on the Pixel rose from 28.44 ms on revision 38 to 50.88 ms on revision 39. The ratio is 1/8. A separate ARM64 experiment on CPU 6 identified the two Horner chains as the main cost. Revision 40 interleaves the independent numerator and denominator steps and takes advantage of the 59 low zero bits for alignment. Positive terms only need to shift right by one if the sum carries. Lost bits still contribute to sticky rounding. The translated loop took 38.83 ms on revision 40 and 38.89 ms on revision 41. These were separate runs. The reduced DLL lacks FPATAN.

### Working precision for FYL2X and FYL2XP1

The [native interval experiment](../crates/hex-omen/log-rounding.c) varies ST(1) to measure an intermediate that the x87 stack never exposes directly. Suppose the processor forms a logarithm L, then multiplies by a positive y and rounds towards zero. If the stored magnitude is a, the magnitude of L must lie between a/y inclusive and (a + ulp)/y exclusive. Each of 28,259 inputs used 96 different multipliers. The experiment intersects their bounds using 200-bit MPFR arithmetic. It restricts the inputs to the reduced interval and uses the mathematical logarithm for the exponent of the grid.

A [67-bit grid](adaptive-x87/log-grid.csv) missed 14,087 intervals. A 68-bit grid reached every interval and gave a unique candidate for 28,069 of them. Finer grids can also intersect all the intervals. This establishes the coarsest compatible grid tested on the Ryzen. It cannot identify the physical datapath.

HEX uses a nearest-even 68-bit working precision, independent of guest PC and RC. For FYL2X it separates the integer exponent e and chooses a mantissa m close to one. It evaluates t = (m − 1)/(m + 1). For small FYL2XP1 inputs it uses t = x/(2 + x) to avoid cancellation. The linear term 2t/ln(2) is rounded before adding e. A separately rounded odd correction starting at degree three is added last. Only then does HEX multiply by ST(1) and round in the guest mode. A sticky bit retains any discarded tail of the product. Very small arguments skip the correction. The choice of reduction outside the defined interval follows the measured Ryzen behaviour described below.

Revision 37 used a [polynomial fit](../scripts/fit-x87-log.py) to the difference from the ideal odd series. It left [four discrepancies](adaptive-x87/log-prior-differences.csv) on the original independent stream. A separate sweep concentrated near the reduction boundaries found [1,106 differences](adaptive-x87/log-prior-boundaries.csv). Reusing the rounded linear term in the correction and refitting a single polynomial reduced the latter count to 332 but raised the former to six. That experiment was discarded.

**Recovering the rounding order.** The new model uses a cubic P and a monic quartic Q in z = t². Both have alternating signs starting with a positive constant. The linear term L, the square and every product and subtraction in Horner evaluation are rounded separately to 68 bits. The correction is computed as follows, with R denoting rounding to nearest even at 68 bits.

```text
z = R(t × t)
L = R(t × R(2 / ln(2)))
correction = R(R(R(L × z) × P(z)) / Q(z))
```

In the native experiments, varying the multiplier after FYL2X narrowed the interval for the unscaled logarithm. A rational approximation to the measured correction suggested the degrees of P and Q. At 17 points in the reduced range I measured how the rounding differences oscillated across consecutive input significands. The local frequencies were consistent with the derivatives of those two polynomials, scaled by their respective rounding steps. Comparing the phases at progressively wider separations refined the estimates. I tested candidate coefficients on inputs where changing a rounded intermediate could affect the final result. In particular, rounding P/Q before multiplying by L × z failed such comparisons. This is an empirical model of the observed Ryzen.

Ten [regression inputs](../crates/hex-charm/src/v2/x87/tests.rs) distinguish each fitted coefficient from its immediate neighbours. An independent [rational arithmetic check](../scripts/check-x87-log.py) changes one coefficient at a time in each direction. All [16 perturbations](adaptive-x87/log-sensitivity.csv) change at least one native result. This check does not establish uniqueness under simultaneous changes. The leading coefficient of Q is fixed at one.

**Independent checks.** The Rust tests use separate seeds, all three precision controls and four rounding modes. Every fifth multiplier is a signed power of two. In the first stream each instruction has three bands of 32,768 inputs. For FYL2X these cover arguments near one, positive normals across the exponent range and positive subnormals. For FYL2XP1 they cover signed arguments with exponents −3 to −8, smaller normal arguments and signed subnormals. On these 196,608 inputs an [earlier helper](adaptive-x87/log-before.csv) differed 5,935 times. [Revision 37](adaptive-x87/log-prior-comparison.csv) differed four times. [Revision 38](adaptive-x87/log-helper.csv) matched every result and status word.

The second stream uses 262,144 inputs per band. Bands 0, 1 and 4 use the three distributions above. For FYL2X, bands 2 and 3 concentrate on either side of √2 and 1/√2, then on either side of one. For FYL2XP1 they sample just inside the positive and negative endpoints of the defined interval. The helper matched all 2,621,440 cases. Both Rust tests now require exact agreement.

The [Windows guest](../crates/hex-rune/tests/x87-trans.c) repeated the [original](adaptive-x87/log-comparison.csv) and [boundary](adaptive-x87/log-boundaries.csv) comparisons under QEMU and on the [Pixel](adaptive-x87/log-boundary-loaders.txt). Native x86, QEMU and the handset emitted identical streams of ten-byte values and two-byte status words in the [original run](adaptive-x87/log-hashes.txt) and [boundary run](adaptive-x87/log-boundary-hashes.txt). In the first attempt at the latter, Wine loader diagnostics interrupted guest records. The runner rejected that stream. It now captures guest output separately on the handset.

**Cost.** On the Pixel the [fixed-input FYL2XP1 test](adaptive-x87/log-timing.csv) took 37.59 ms on revision 41 for 100,000 sequences against 26.83 ms on revision 37. FYL2X took 12.29 ms against 12.31 ms on those same revisions. The latter input is a power of two and bypasses the correction. These were separate runs. The reduced DLL lacks both operations.

### Simultaneously unmasked exceptions and the FYL2XP1 reduction

For FPATAN, FYL2X and FYL2XP1 the [native Rust test](../crates/hex-charm/src/v2/x87/tests.rs) now checks all 64 mask settings at PC=64, all four rounding modes and all ordered pairs of 28 operands. FXSAVE records the status and live registers before the next waiting instruction. Where an exception suppresses the pop, both stack entries must survive. OMEN repeats all 256 control words on three selected pairs and compares the whole translated state including instruction metadata.

This test exposed 16 disagreements with revision 39. With x = 1/2 and y the largest positive subnormal, the Ryzen and HEX differed by one significand step and C1 in the wrapped underflow result. This x lies outside the architecturally defined FYL2XP1 interval. A sweep across both sides of zero compared direct x/(2 + x) reduction with the normalised logarithm of 1 + x. The measurements favour direct reduction for −2/5 ≤ x ≤ 2/3, equivalent to |x/(2 + x)| ≤ 1/4. Revision 40 tests the original binary80 input against these limits before dividing. Beyond either limit the existing exponent reduction avoids evaluating the rational function at a large argument. This also removes the 56-term series previously used outside the fitted range.

The [Windows probe](../crates/hex-rune/tests/x87-masks.c) uses the same 602,112 exception cases and a second stream of 524,288 inputs around the two reduction thresholds. It captures CW, SW, abridged tags and the ten-byte payload of each live register. The [previous DLL under QEMU](adaptive-x87/mask-v39-loader.txt) differed from native on [11,983 records](adaptive-x87/mask-v39.csv), all outside the defined interval. The [current build](adaptive-x87/mask-loaders.txt) matched every [native record](adaptive-x87/mask-comparison.csv) on the Pixel and under QEMU. The [hashes](adaptive-x87/mask-hashes.txt) cover the binaries and full streams. This checks pending state before delivery. The separate Wine probes exercise delivery and resumption.

### Comparison across all eight instructions

Three comparisons have different purposes.

* **Strict OMEN** covered 13,012 cases across the eight instructions, including signed zeros, normal and subnormal values, pseudo-denormals, neighbours of π/2, π, infinities, invalid encodings, NaNs, range rejection, empty and full stacks, all three precision settings, all four rounding modes and individual and combined exception masks. These passed with exact results, flags, live registers, metadata and tags. Out-of-domain results are observations of this processor and may differ elsewhere.
* **Broader native sweep** compared [155,648 cases](adaptive-x87/trans-profile.csv) with the software helper. Bands 0 to 4 use exponent −1, exponents 0 to 62, exponents −1 to −36, much smaller exponents and subnormals respectively. F2XM1 and FYL2XP1 omit band 1. FYL2XP1 reduces exponents in bands 0 and 2 by another two. FYL2X uses positive arguments. ST(1) varies in sign, significand and exponent for the binary operations. Revision 38 differed on four FPATAN inputs. All eight instructions now require and achieved exact result and status agreement across the sweep.
* **Translated guest** ran the [same fixture](../crates/hex-rune/tests/x87-trans.c) on the [Ryzen](adaptive-x87/trans-native.txt) and [Pixel](adaptive-x87/trans-device.txt). QEMU reproduced the physical result and status fields. All [2,432 vectors](adaptive-x87/trans.csv) matched native results and status, including both previous FPATAN discrepancies. Earlier experiments showed that this short fixture can miss errors caught by the larger streams. The timing column gives median milliseconds for 100,000 load, operation, status read and pop sequences. Each uses five repetitions after warm-up on a fixed input. The reduced DLL lacks those instructions, so no comparative speedup is available.

## Reproduction

Run from the repository root with the HEX toolchain installed. Set `BASELINE_DLL` to a verified reduced DLL from the base revision. The MMX transfer comparison takes `REV52_DLL` as its first argument. That DLL is retained locally in `target/adaptive/v44/rev52.dll` with the [revision 52 hash](adaptive-x87/rev52/hashes.txt). The physical runner expects one USB handset already provisioned by TRIWIZARD and its cross workload executable under the sibling checkout. Set `CONTEXT_DLL` to the previous [revision 53 context recovery build](adaptive-x87/rev53-context/hashes.txt) for the callback comparison. Set `TRIWIZARD_ROOT` for another location.

```bash
source scripts/env.sh
export HEX_WINEPREFIX="$PWD/target/x87-test-prefix"
cargo test --workspace --locked
cargo test -p hex-charm register_holes
cargo test -p hex-charm scalar_
cargo test -p hex-charm scheduled_broadcast
# Optional conversion experiment on an AVX-capable x86-64 host.
gcc -mavx -O2 -Wall -Wextra -Werror crates/hex-omen/scalar-conversion.c -o target/scalar-conversion
target/scalar-conversion | cmp - docs/adaptive-x87/scalar-conversion.csv
# Standalone ARM64 conversion timings with a USB Pixel and an x86-64 reference.
scripts/bench-scalar-conversion.sh target/new-scalar-cost
scripts/summarise-scalar-conversion.py docs/adaptive-x87/scalar | cmp - docs/adaptive-x87/scalar/summary.csv
cargo test -p hex-charm logarithm_boundaries -- --nocapture
scripts/verify-omen.sh
cargo test -p hex-omen --target aarch64-unknown-linux-gnu
scripts/build-dll.sh
HEX_ENGINE=v2 crates/hex-rune/tests/bridge.sh
HEX_ENGINE=stage3a crates/hex-rune/tests/bridge.sh
crates/hex-rune/tests/mem_stress.sh
for capture in docs/adaptive-x87/rev{84,86,87}; do
    scripts/summarise-x87-kernels.py "$capture" | cmp - "$capture/kernels.csv"
done
for capture in docs/adaptive-x87/rev{84,86}; do
    scripts/summarise-x87.py "$capture/affinity" --status --affinity | cmp - "$capture/affinity/affinity.csv"
done
archive78=docs/adaptive-x87/rev78
store_checks=docs/adaptive-x87/rev66
previous=docs/adaptive-x87/rev63
scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-x87-run
AFFINITY_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-affinity-run
CHECK_CROSS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-cross-check
CROSS_AFFINITY_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-pinned-workloads
scripts/summarise-x87-workloads.py "$archive78/workloads" | cmp - "$archive78/workloads/workloads.csv"
scripts/summarise-x87.py docs/adaptive-x87
scripts/summarise-x87.py docs/adaptive-x87 --per-launch
scripts/summarise-x87.py "$previous" | cmp - "$previous/summary.csv"
scripts/summarise-x87.py "$previous/bound" --affinity | cmp - "$previous/bound/affinity.csv"
scripts/summarise-x87.py "$archive78/focused" --focused-only --rounds 8 | cmp - "$archive78/focused/summary.csv"
scripts/summarise-x87.py "$archive78/variants" --variants --rounds 4 | cmp - "$archive78/variants/summary.csv"
scripts/summarise-x87.py docs/adaptive-x87/affinity --affinity
scripts/summarise-x87.py docs/adaptive-x87/focused --focused-only --rounds 8
scripts/summarise-trans.py docs/adaptive-x87
cargo test -p hex-charm transcendental_profile -- --nocapture
cargo test -p hex-charm logarithm_holdout -- --nocapture
scripts/summarise-x87-log.py target/new-x87-run --strict
CHECK_LOG_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-log-check
scripts/summarise-x87-log.py target/new-log-check --boundaries --strict
cargo test -p hex-charm logarithm_coefficients -- --nocapture 2>&1 | python3 scripts/check-x87-log.py | cmp - docs/adaptive-x87/log-sensitivity.csv
cargo test -p hex-charm repeat_ -- --nocapture
cargo test -p hex-charm exp_holdout
cargo test -p hex-charm tangent_holdout
cargo test -p hex-charm sincos_holdout
cargo test -p hex-charm angle_holdout -- --nocapture
cargo test -p hex-charm angle_boundaries -- --nocapture
cargo test -p hex-charm angle_coefficients -- --nocapture 2>&1 | python3 scripts/check-x87-atan.py | cmp - docs/adaptive-x87/atan-sensitivity.csv
FOCUSED_ONLY=1 ROUNDS=8 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/longer-focused
CHECK_EXP_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-exp-check
CHECK_TAN_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-tan-check
CHECK_SINCOS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-sincos-check
cargo test -p hex-charm logarithm_reduction
cargo test -p hex-charm transcendental_edges
CHECK_WRITABLE_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-writable-check
STATUS_ONLY=1 ROUNDS=8 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-status
AFFINITY_ONLY=1 STATUS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-status-affinity
CHECK_ENVIRONMENT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-environment-check
SINGLE_BLOCK=1 CHECK_ENVIRONMENT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-environment
ENVIRONMENT_ONLY=1 scripts/verify-x87-wine.sh target target/new-environment-replay
CHECK_SAHF_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-sahf-check
CHECK_STREAM_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-stream-check
SINGLE_BLOCK=1 CHECK_STREAM_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/single-stream
STREAM_ONLY=1 scripts/verify-x87-wine.sh target target/stream-replay
CHECK_WORDS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-words-check
WORDS_ONLY=1 scripts/verify-x87-wine.sh target target/new-words-replay
SINGLE_BLOCK=1 CHECK_SPLIT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-split
CHECK_SPLIT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-split-check
CHECK_EXCEPTIONS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-exceptions-check
scripts/summarise-x87-exceptions.py target/new-exceptions-check/exceptions-native.txt target/new-exceptions-check/exceptions-device.txt
ARRAYS_ONLY=1 ROUNDS=4 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-arrays
scripts/summarise-x87.py "$archive78/arrays" --arrays --rounds 4 | cmp - "$archive78/arrays/summary.csv"
CHECK_RECOVERY_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-recovery
CHECK_STACK_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-stack-check
SINGLE_BLOCK=1 CHECK_STACK_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-stack
cmp target/new-stack-check/stack.csv "$archive78/stack.csv"
CHECK_REDUCE_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-reduce-check
cargo test -p hex-charm reduction_masks -- --nocapture
gcc -O2 -Wall -Wextra -Werror crates/hex-omen/scale-boundaries.c -o target/scale-boundaries
target/scale-boundaries | cmp - "$previous/scale.csv"
CHECK_PRIORITY_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-priority-check
SINGLE_BLOCK=1 CHECK_PRIORITY_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-priority
scripts/summarise-x87-priority.py target/new-priority-check/{priority-native,priority-device}.txt | cmp - "$store_checks/priority.csv"
PRIORITY_ONLY=1 scripts/verify-x87-wine.sh target target/new-priority-replay
QEMU_CPU=cortex-a53 PRIORITY_ONLY=1 scripts/verify-x87-wine.sh target target/new-priority-a53
CHECK_UNALIGNED_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-unaligned-check
SINGLE_BLOCK=1 CHECK_UNALIGNED_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-unaligned
CHECK_POINTERS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-pointers-check
SINGLE_BLOCK=1 CHECK_POINTERS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-pointers
scripts/summarise-x87-pointers.py target/new-pointers-check/{pointers-native,pointers-device}.txt | cmp - "$store_checks/pointers.csv"
CHECK_DECIMAL_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-decimal-check
SINGLE_BLOCK=1 CHECK_DECIMAL_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-decimal
scripts/summarise-x87-decimal.py target/new-decimal-check/{decimal-native,decimal-device}.txt | cmp - "$previous/decimal.csv"
for f in chains compare; do
    flag=CHECK_${f^^}_ONLY
    env "$flag=1" scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll "target/new-$f-check"
    env "$flag=1" SINGLE_BLOCK=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll "target/new-single-$f"
    cmp "target/new-$f-check/$f.csv" "$archive78/$f.csv"
done
CHECK_SCALED_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-scaled-check
SINGLE_BLOCK=1 CHECK_SCALED_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-scaled
CHECK_SUMS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-sums-check
SINGLE_BLOCK=1 CHECK_SUMS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-sums
CHECK_SUMFAULT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-sumfault-check
SINGLE_BLOCK=1 CHECK_SUMFAULT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-sumfault
for fixture in sums sumfault; do
    scripts/summarise-x87-sums.py "$fixture" "target/new-$fixture-check/$fixture-native.txt" \
        "target/new-$fixture-check/$fixture-device.txt" | cmp - "$archive78/$fixture.csv"
done
SCALAR_WINDOWS_ONLY=1 scripts/verify-x87-wine.sh target target/new-sum-replay
CHECK_GUARDS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-guards-check
SINGLE_BLOCK=1 CHECK_GUARDS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-guards
scripts/summarise-x87-guards.py target/new-guards-check/{guards-native,guards-device}.txt | cmp - "$archive78/guards.csv"
CHECK_RANGE_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-range-check
SINGLE_BLOCK=1 CHECK_RANGE_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-range
scripts/summarise-x87-range.py target/new-range-check/{range-native,range-device}.txt | cmp - "$previous/range.csv"
CHECK_EDIT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-edit-check
CONTINUATIONS_ONLY=1 scripts/verify-x87-wine.sh target target/new-continuations
for form in ordinary extended structured; do
    for single in 0 1; do
        CHECK_EDIT_ONLY=1 REMOTE_APC=1 CONTINUE_FORM=$form SINGLE_BLOCK=$single \
            scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll "target/edit-$form-$single"
    done
done
scripts/summarise-x87-workloads.py docs/adaptive-x87/rev83/workloads | cmp - docs/adaptive-x87/rev83/workloads/workloads.csv
scripts/summarise-x87-edits.py target/new-edit-check/{edit-native,edit-device}.txt | cmp - "$previous/edits.csv"
# Isolate callback handling from stack movement in the same suite.
gcc -O2 -DUNCHANGED_RSP crates/hex-rune/tests/x87-edit.c -o target/edit-fixed-native
target/edit-fixed-native >target/edit-fixed-native.txt
x86_64-w64-mingw32-clang -O2 -D__USE_MINGW_ANSI_STDIO=0 -DUNCHANGED_RSP \
    crates/hex-rune/tests/x87-edit.c -o target/edit-fixed.exe
WINEDEBUG=-all scripts/run-hex-wine.sh target/edit-fixed.exe >target/edit-fixed.txt
cmp target/edit-fixed-native.txt target/new-edit-check/edit-native.txt
scripts/summarise-x87-edits.py target/edit-fixed-native.txt target/edit-fixed.txt | cmp - "$previous/edits-fixed.csv"
CHECK_CONTROL_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-control-check
scripts/summarise-x87-control.py target/new-control-check/{control-native,control-device}.txt | cmp - "$previous/control.csv"
SINGLE_BLOCK=1 CHECK_CONTROL_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-control
SINGLE_BLOCK=1 CHECK_EDIT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-edit
SINGLE_BLOCK=1 CHECK_MMX_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-mmx
SINGLE_BLOCK=1 CHECK_CONVERT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-convert
SINGLE_BLOCK=1 CHECK_TINY_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-single-tiny
CALLBACKS_ONLY=1 ROUNDS=4 scripts/bench-x87.sh "$CONTEXT_DLL" target/hex-dll/hex.dll target/new-callbacks
scripts/summarise-x87.py "$previous/callbacks" --callbacks --rounds 4 | cmp - "$previous/callbacks/summary.csv"
CHECK_MOVSB_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-movsb-check
CHECK_LEGACY_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-legacy-check
CHECK_TAGS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-tags-check
scripts/summarise-x87-tags.py target/new-tags-check/{tags-native,tags-device}.txt --strict | cmp - "$previous/tags-rev63.csv"
# For the MMX transition cost experiment, use the verified revision 52 DLL in the first slot.
ALIASES_ONLY=1 ROUNDS=4 scripts/bench-x87.sh "$REV52_DLL" target/hex-dll/hex.dll target/new-aliases
scripts/summarise-x87.py "$previous/aliases" --aliases --rounds 4 | cmp - "$previous/aliases/summary.csv"
CHECK_MMX_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-mmx-check
CHECK_CONVERT_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-convert-check
scripts/summarise-x87-convert.py target/new-convert-check/{convert-native,convert-device}.txt | cmp - "$previous/convert.csv"
CHECK_TINY_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-tiny-check
scripts/summarise-x87-tiny.py target/new-tiny-check/{tiny-native,tiny-device}.txt | cmp - "$store_checks/tiny.csv"
# The conversion test varies MXCSR to select two paths in the same DLL.
CONVERSIONS_ONLY=1 ROUNDS=4 scripts/bench-x87.sh target/hex-dll/hex.dll target/hex-dll/hex.dll target/new-conversions
scripts/summarise-x87.py "$previous/conversions" --conversions --rounds 4 | cmp - "$previous/conversions/summary.csv"
SCALAR_ADD_ONLY=1 ROUNDS=4 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-scalar-add
AFFINITY_ONLY=1 SCALAR_ADD_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-scalar-bound
scripts/summarise-x87.py "$previous/scalar-bound" --affinity --scalar-add | cmp - "$previous/scalar-bound/affinity.csv"
scripts/summarise-x87.py "$archive78/scalar-add" --scalar-add --rounds 4 | cmp - "$archive78/scalar-add/summary.csv"
CHECK_PAIRS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-pair-check
CHECK_MASKS_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-mask-check
scripts/summarise-x87-masks.py target/new-mask-check/mask-native.txt target/new-mask-check/mask-device.txt
VARIANTS_ONLY=1 ROUNDS=4 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-variants
CHECK_ATAN_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-atan-check
scripts/summarise-x87-atan.py target/new-atan-check --strict
CHECK_ATAN_BOUNDARIES_ONLY=1 scripts/bench-x87.sh "$BASELINE_DLL" target/hex-dll/hex.dll target/new-atan-boundaries
scripts/summarise-x87-atan.py target/new-atan-boundaries --strict
scripts/summarise-trans.py docs/adaptive-x87 --strict
# Replay the completed physical runs using the same release DLL.
scripts/verify-x87-wine.sh target target/new-wine-replay
python3 scripts/bound-x87-atan.py | cmp - docs/adaptive-x87/atan-bound.csv
```

The optional arithmetic proofs used the Python package `z3-solver` with Z3 5.5.0.

```bash
python3 scripts/prove-x87-guards.py | cmp - docs/adaptive-x87/rev86/guard-proof.csv
python3 scripts/prove-x87-arrays.py | cmp - docs/adaptive-x87/rev52/arrays-proof.csv
python3 scripts/prove-x87-add.py | cmp - docs/adaptive-x87/add-proof.csv
python3 scripts/prove-wide-div.py | cmp - docs/adaptive-x87/div-proof.csv
```

The optional native experiment requires GCC, MPFR 4.2 or later and GMP on Linux x86-64. Both GCC optimisation levels used here (`-O0` and `-O2`) produced identical CSV output.

```bash
gcc -O2 -Wall -Wextra -Werror crates/hex-omen/transcendental-reference.c -lmpfr -lgmp -o target/transref
target/transref --sweep | cmp - docs/adaptive-x87/period.csv
target/transref --tiny-exp | cmp - docs/adaptive-x87/tiny-exp.csv
target/transref | cmp - docs/adaptive-x87/transcendentals.csv
gcc -O2 -Wall -Wextra -Werror crates/hex-omen/tiny-tangent.c -lgmp -o target/tiny-tangent
target/tiny-tangent | cmp - docs/adaptive-x87/tiny-tangent.csv
gcc -O2 -Wall -Wextra -Werror crates/hex-omen/atan-rounding.c -o target/atan-rounding
# Historical polynomial used through revision 38. Requires NumPy.
target/atan-rounding --fit | OPENBLAS_NUM_THREADS=1 python3 scripts/fit-x87-atan.py > target/atan-coefficients

gcc -O2 -Wall -Wextra -Werror crates/hex-omen/sincos-rounding.c -o target/sincos-rounding
python3 scripts/check-x87-sincos.py target/sincos-rounding | cmp - docs/adaptive-x87/sincos-sensitivity.csv
gcc -O2 -Wall -Wextra -Werror crates/hex-omen/tangent-rounding.c -o target/tangent-rounding
python3 scripts/check-x87-tangent.py target/tangent-rounding | cmp - docs/adaptive-x87/tangent-terms.csv
```

Reproducing the exponential scales and the historical polynomial fit also requires Python with NumPy. A different CPU may produce different intervals. The fitting step is an offline experiment and never writes to the translator.

```bash
gcc -O2 -Wall -Wextra -Werror crates/hex-omen/exp-rounding.c -o target/exp-rounding
python3 scripts/fit-x87-exp.py target/exp-rounding | cmp - docs/adaptive-x87/exp-fit.csv
python3 scripts/fit-x87-exp.py target/exp-rounding --boundary | cmp - docs/adaptive-x87/exp-boundary.csv
gcc -O3 -Wall -Wextra -Werror crates/hex-omen/exp-intervals.c -o target/exp-intervals
target/exp-intervals > target/exp-inputs.txt
python3 scripts/fit-x87-exp.py target/exp-rounding --refine target/exp-inputs.txt | cmp - docs/adaptive-x87/exp-refinement.csv
gcc -O2 -Wall -Wextra -Werror crates/hex-omen/log-rounding.c -lmpfr -lgmp -o target/log-rounding
target/log-rounding > target/log-fit.csv 2> target/log-grid.csv
cmp target/log-grid.csv docs/adaptive-x87/log-grid.csv
scripts/fit-x87-log.py < target/log-fit.csv > target/log-coefficients.txt
```

### Reproducing the application comparison

Use a fresh copy of TRIWIZARD at the revision above, prepared with its normal local dependencies. Run these commands from that copy. Set `HEX_ROOT` to this checkout and `BASELINE_DLL` to the verified reduced build. Use one connected Pixel 7 Pro with the isolated lab directory absent. The patch only affects this test copy of TRIWIZARD. Its cleanup command targets the isolated directory, so use the same patched executable throughout.

```bash
evidence="$HEX_ROOT/docs/adaptive-x87"
patch -p1 < "$evidence/openttd/lab.patch"
mkdir -p .cache
cp "$BASELINE_DLL" .cache/reduced.dll
cargo build --release --locked
tw=./target/release/triwizard
"$tw" deploy --device pixel-7-pro --hex-repo "$HEX_ROOT" --hex-dll "$HEX_ROOT/target/hex-dll/hex.dll"
settings=(--hex-repo "$HEX_ROOT" --device pixel-7-pro --android-direct-only --ticks 100000
          --cooldown-temp-c 36 --cooldown-timeout-s 300)
# Revision 49 also ran the forensics suite with five iterations.
sha256sum "$HEX_ROOT/target/hex-dll/hex.dll" .cache/reduced.dll |
    awk '{print $1, NR == 1 ? "candidate.dll" : "reduced.dll"}' > .cache/comparison-hashes.txt
"$tw" run "${settings[@]}" --suite long-baseline --iterations 13 --seed 596 --label new-comparison
"$HEX_ROOT/scripts/summarise-x87-openttd.py" results/new-comparison.jsonl .cache/comparison-hashes.txt
"$tw" clean --device pixel-7-pro
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev86/openttd/balanced.jsonl" "$evidence/rev86/hashes.txt" |
    cmp - "$evidence/rev86/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev84/openttd/balanced.jsonl" "$evidence/rev84/hashes.txt" |
    cmp - "$evidence/rev84/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev78/openttd/balanced.jsonl" "$evidence/rev78/hashes.txt" |
    cmp - "$evidence/rev78/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev64/openttd/balanced.jsonl" "$evidence/rev64/hashes.txt" |
    cmp - "$evidence/rev64/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev63/openttd/balanced.jsonl" "$evidence/rev63/hashes.txt" |
    cmp - "$evidence/rev63/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev62/openttd/balanced.jsonl" "$evidence/rev62/hashes.txt" |
    cmp - "$evidence/rev62/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev61/openttd/balanced.jsonl" "$evidence/rev61/hashes.txt" |
    cmp - "$evidence/rev61/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev56-record/openttd/balanced.jsonl" "$evidence/rev56-record/hashes.txt" |
    cmp - "$evidence/rev56-record/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev56/openttd/balanced.jsonl" "$evidence/rev56/hashes.txt" |
    cmp - "$evidence/rev56/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev55/openttd/balanced.jsonl" "$evidence/rev55/hashes.txt" |
    cmp - "$evidence/rev55/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev54/openttd/balanced.jsonl" "$evidence/rev54/hashes.txt" |
    cmp - "$evidence/rev54/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev53-context/openttd/balanced.jsonl" "$evidence/rev53-context/hashes.txt" |
    cmp - "$evidence/rev53-context/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev53/openttd/balanced.jsonl" "$evidence/rev53/hashes.txt" |
    cmp - "$evidence/rev53/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev52/openttd/balanced.jsonl" "$evidence/rev52/hashes.txt" |
    cmp - "$evidence/rev52/openttd/balanced.csv"
"$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/rev50/openttd/balanced.jsonl" "$evidence/rev50/hashes.txt" |
    cmp - "$evidence/rev50/openttd/balanced.csv"
for run in trials balanced; do
    "$HEX_ROOT/scripts/summarise-x87-openttd.py" "$evidence/openttd/$run.jsonl" "$evidence/hashes.txt" |
        cmp - "$evidence/openttd/$run.csv"
done
```

The final loop checks the archived revision 49 comparisons. Its five-round run used `--suite forensics --iterations 5` with the default seed 12345. For a new timing run use a fresh label in an empty results directory. The same validator accepts a complete raw TRIWIZARD JSONL file in place of a record extract. For a fresh build supply its actual DLL hashes in the same two-column format.

## Compatibility still open

* The priority matrix covers all 8,192 FWAIT cases for the selected status and control fields. Native Windows code selection, other simultaneous conditions, native-only callbacks, long jumps, unwind consolidation callbacks, asynchronous interruption at arbitrary JIT positions and exceptional operands need broader differential coverage. NtContinue and NtContinueEx tests cover controlled APC delivery from the same or a second thread under Wine. Other continuation types, arbitrary delivery points and native Windows behaviour remain open.
* The transcendental models match the sampled Ryzen cases. The rounding models and selected metadata profile need comparison on other processors and under different segment conventions.
* The page tests assume stable mappings and ordinary RAM. Concurrent remapping, device memory, non-temporal cache behaviour, reserved encodings and other non-default environment images still need qualification.
* The scalar SSE checks near the subnormal boundary cover masked ADDSS, SUBSS, MULSS, ADDSD, SUBSD and MULSD; `fploop.rs` additionally accelerates pure-load counted SSE/SSE2 reduction loops with hardware `FPCR.FZ=1` subnormal/underflow trapping and exit NaN checks. Unmasked arithmetic exceptions, scalar division/square-root outside `fploop`, packed arithmetic outside `fploop` and AVX need separate tests. The MMX conversion tests exercise selected unmasked exceptions.
* This change targets RUNE v2. Stage 3A and SPELL keep their existing arithmetic. One AMD processor and one Android handset cannot qualify behaviour across Intel, AMD and ARM64 implementations.
* Revision 88 beats reduced HEX on all three pinned application-style workloads across all three CPU cores (35/36 pairs), including scalar N-body on CPU 0 (−20.18%). Across the 32 dedicated x87 kernels it won 193/200 pairs; `statusMemory` remains sensitive to core placement unpinned (0.930× unpinned; 1.435×/1.034×/0.994× pinned on CPUs 0/4/6).
* Revision 86 improved both OpenTTD medians, with three slower rounds at 100,000 ticks. The three-engine comparison covers a single game. Standard six-engine TRIWIZARD forensics, sustained workload, thermal and discharge-based energy measurements and independent review for a merge remain outstanding. Keep this build experimental.
