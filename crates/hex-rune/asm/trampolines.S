// GuestState offsets are asserted by hex_state::offsets. Each emulator stack
// frame stores the previous frame pointer, fault marker and optional
// continuation RSP/RIP just after the 0x340-byte state.
// Rust never has to return across an EC transfer. Re-entry gets its own slice.
.text
.p2align 2
.globl "#hex_start"
"#hex_start":
    mov w0, #1
    ret

.globl "#hex_teb"
"#hex_teb":
    mov x0, x18
    ret

// An ordinary Rust function pointer call would invoke the EC call checker
// on a JIT page. This private ABI accepts only a published native block.
.globl "#hex_run_block"
"#hex_run_block":
    br x1

.globl ExitToX64
ExitToX64:
    mov x6, #0
    b .Lnew
.globl "#BeginSimulation"
"#BeginSimulation":
    mov x6, #3
.Lnew:
    ldr x16, [x18, #0x1788]
    ldr x17, [x16, #0x30]
    ldr x15, [x16, #8]
    cbz x17, .Lfirst
    // A translated fault abandons its Rust stack. NtContinue must reuse
    // that frame, even after nested guest exception-handler callbacks.
    cmp x6, #3
    b.ne .Lnested
    ldr x7, [x17, #0x348]
    cbz x7, .Lcheck_unwind
.Lfault_resume:
    mov x6, #4 // Resume a known, initialised fault frame.
    b .Lreuse
.Lcheck_unwind:
    // A queued APC may be on a different guest stack to its caller.
    // A handler may also edit RSP. For an explicit nested continuation
    // match both destination registers before following the private link
    // to the faulted frame. Guest register values are never pointers here.
    ldr x10, [x16, #0x18]
    ldr x7, [x10, #0x98]
    ldr x8, [x17, #0x350]
    cbz x8, .Lstack_order
    cmp x7, x8
    b.ne .Lstack_order
    ldr x8, [x17, #0x358]
    ldr x9, [x10, #0xf8]
    cmp x8, x9
    b.ne .Lstack_order
    ldr x17, [x17, #0x340]
    b .Lfault_resume
.Lstack_order:
    // RtlUnwindEx can resume guest code via NtContinue without returning
    // through an EC thunk. The restored AMD64 RSP identifies which native
    // calls have been unwound. Keep callers above it on this downward stack.
    ldr x8, [x17, #0x20]
    cmp x7, x8
    b.lo .Lnested
.Lunwind:
    ldr x8, [x17, #0x340]
    cbz x8, .Lreuse
    ldr x9, [x8, #0x20]
    cmp x7, x9
    b.lo .Lreuse
    mov x17, x8
    b .Lunwind
.Lreuse:
    str xzr, [x17, #0x348]
    str xzr, [x17, #0x350]
    str xzr, [x17, #0xb8]
    str x17, [x16, #0x30]
    mov x15, x17
    b .Ldispatch
.Lnested:
    // A nested ExitToX64/BeginSimulation callback may drop JitGuard, retire slabs,
    // or fault without unwinding hex_v2_enter's RAS header. Force the outer EC
    // call's RetToEntryThunk onto .Lret_slow to re-enter dispatch cleanly.
    str xzr, [x17, #0xb8]
    sub x15, x17, #0x8000
.Lfirst:
    sub x15, x15, #0x360
    ldr x7, [x16, #0x10]
    add x7, x7, #0x7000
    cmp x15, x7
    b.lo .Loverflow
    str x17, [x15, #0x340]
    str xzr, [x15, #0x348]
    str xzr, [x15, #0x350]
    str x15, [x16, #0x30]
    cmp x6, #3
    b.eq .Ldispatch
    mov x7, sp
    b .Lpush
.Loverflow:
    brk #1

.globl RetToEntryThunk
RetToEntryThunk:
    mov x6, #1
    ldr x11, [x18, #0x1788]
    ldr x17, [x11, #0x30]
    cbz x17, .Lret_slow
    ldr x10, [x17, #0xb8]
    cbz x10, .Lret_slow
    // Fast inline ARM64EC return directly back to caller's RAS landing pad (or hex_v2_ret_ibc).
    str xzr, [x17, #0xb8]
    ldr x7, [x17, #0x20]
    and x9, x7, #-16
    mov x15, sp
    cmp x15, x9
    csel x15, x7, x15, eq
    stp q14, q15, [x17, #0x1a0]
    mov sp, x10
    mov w7, #1
    strb w7, [x11]
    ldr x16, [x11, #0x48]
    ldur x11, [x16, #-0x58]
    mov x6, x30
    ldr x30, [sp], #16
    ret
.Lret_slow:
    mov x9, x30
    b .Lresume
.globl DispatchJump
DispatchJump:
    mov x6, #2
.Lresume:
    ldr x16, [x18, #0x1788]
    ldr x15, [x16, #0x30]
    cbz x15, .Loverflow
    str xzr, [x15, #0x350] // A rejected continuation returns normally.
    str xzr, [x15, #0xb8]
    // Recover the exact pre-alignment stack pointer on a balanced return.
    ldr x7, [x15, #0x20]
    and x17, x7, #-16
    cmp sp, x17
    b.eq .Lbalanced
    mov x7, sp
.Lbalanced:
    cmp x6, #1
    b.eq .Lcapture
.Lpush:
    str x30, [x7, #-8]!
.Lcapture:
    stp x8, x0, [x15]
    stp x1, x27, [x15, #0x10]
    stp x7, x29, [x15, #0x20]
    stp x25, x26, [x15, #0x30]
    stp x2, x3, [x15, #0x40]
    stp x4, x5, [x15, #0x50]
    stp x19, x20, [x15, #0x60]
    stp x21, x22, [x15, #0x70]
    str x9, [x15, #0x80]
    str x18, [x15, #0x90]
    stp q0, q1, [x15, #0xc0]
    stp q2, q3, [x15, #0xe0]
    stp q4, q5, [x15, #0x100]
    stp q6, q7, [x15, #0x120]
    stp q8, q9, [x15, #0x140]
    stp q10, q11, [x15, #0x160]
    stp q12, q13, [x15, #0x180]
    stp q14, q15, [x15, #0x1a0]
.Ldispatch:
    mov sp, x15
    mov x0, x15
    mov x1, x6
    mov w7, #1
    strb w7, [x16]
    bl "#hex_rune_dispatch"
    brk #2

// x0 state, x1 target thunk (zero for a direct continuation), x2 guest LR
.globl "#hex_rune_call_ec"
"#hex_rune_call_ec":
    mov x15, x0
    mov x16, x1
    mov x30, x2
    ldr x17, [x18, #0x1788]
    strb wzr, [x17]
    ldr x9, [x15, #0x80]
    ldr x7, [x15, #0x20]
    cbnz x16, .Lcall
    ldr x6, [x15, #0x340]
    str x6, [x17, #0x30]
    mov x16, x9
    ldr x4, [x15, #0x50]
    b .Lrestore
.Lcall:
    mov x4, x7
    and x7, x7, #-16
.Lrestore:
    ldp x8, x0, [x15]
    ldp x1, x27, [x15, #0x10]
    ldr x29, [x15, #0x28]
    ldp x25, x26, [x15, #0x30]
    ldp x2, x3, [x15, #0x40]
    ldr x5, [x15, #0x58]
    ldp x19, x20, [x15, #0x60]
    ldp x21, x22, [x15, #0x70]
    ldp q0, q1, [x15, #0xc0]
    ldp q2, q3, [x15, #0xe0]
    ldp q4, q5, [x15, #0x100]
    ldp q6, q7, [x15, #0x120]
    ldp q8, q9, [x15, #0x140]
    ldp q10, q11, [x15, #0x160]
    ldp q12, q13, [x15, #0x180]
    ldp q14, q15, [x15, #0x1a0]
    mov sp, x7
    br x16

.globl "#hex_v2_enter"
"#hex_v2_enter":
#include "../../hex-charm/src/v2/entry.S"
    b "#hex_x87_step"

// Direct native ARM64EC bridge for NtQueryPerformanceCounter(&local, NULL).
// Runs with InSimulation == 1 on the emulator stack (matching other ntdll helpers).
// Preserves all JIT callee-saved state (x11, x15, x16, x17, x18, x19-x29, x30, sp, q6-q13).
// Returns x9 = performance counter value, w10 = NTSTATUS (0 on success).
.globl "#hex_v2_fast_qpc"
"#hex_v2_fast_qpc":
    sub sp, sp, #0xc0
    stp x16, x17, [sp, #0x00]
    stp x11, x15, [sp, #0x10]
    stp x30, xzr, [sp, #0x20]
    stp q6,  q7,  [sp, #0x30]
    stp q8,  q9,  [sp, #0x50]
    stp q10, q11, [sp, #0x70]
    stp q12, q13, [sp, #0x90]
    str xzr, [sp, #0xb0]
    add x0, sp, #0xb0
    bl "#hex_rune_query_perf_counter"
    mov w10, w0
    ldr x9, [sp, #0xb0]
    ldp q12, q13, [sp, #0x90]
    ldp q10, q11, [sp, #0x70]
    ldp q8,  q9,  [sp, #0x50]
    ldp q6,  q7,  [sp, #0x30]
    ldr x30, [sp, #0x20]
    ldp x11, x15, [sp, #0x10]
    ldp x16, x17, [sp, #0x00]
    add sp, sp, #0xc0
    ret
