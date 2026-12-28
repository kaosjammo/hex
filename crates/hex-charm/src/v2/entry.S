// Shared by the ELF oracle and the ARM64EC trampoline. 0..0xff reserved
// for temporary values in complex instructions. SP never moves in JIT code.
// 0x190..0x1bf holds Global Lazy Flags state:
//   [sp, #0x190] = lazy_op (0 = canonical GuestState.rflags)
//   [sp, #0x198] = lazy_lhs (or result for Logic)
//   [sp, #0x1a0] = lazy_rhs
//   [sp, #0x1a8] = &hex_v2_flush_flags
//   [sp, #0x1b0] = scratch spill (x6, x7) inside hex_v2_flush_flags / hex_v2_flush_cf
//   [sp, #0x1c0] = &hex_v2_flush_cf (CF-only fast flush for register INC/DEC and ADC/SBB)
//   [sp, #0x1c8] = img_anchor (also resident in x11 throughout JIT code)
//   [sp, #0x1d0] = &hex_v2_exit (initialized once in prologue; restored into x30 after flush calls)
//   [sp, #0x1e0] = 1-slot L1d last_ec_ret cache (guest_rip, host_pc) for RetToEntryThunk
    sub sp, sp, #0x200
    stp x19, x20, [sp, #0x100]
    stp x21, x22, [sp, #0x110]
    stp x25, x26, [sp, #0x120]
    stp x27, x29, [sp, #0x130]
    str x30, [sp, #0x140]
    stp d8, d9, [sp, #0x150]
    stp d10, d11, [sp, #0x160]
    stp d12, d13, [sp, #0x170]
    stp d14, d15, [sp, #0x180]
    str xzr, [sp, #0x190]
    adr x10, hex_v2_flush_flags
    str x10, [sp, #0x1a8]
    adr x10, hex_v2_flush_cf
    str x10, [sp, #0x1c0]
    mov x11, x3
    str x3, [sp, #0x1c8]
    adr x10, hex_v2_exit
    str x10, [sp, #0x1d0]
    stp xzr, xzr, [sp, #0x1e0]
    mov x17, x0
    mov x16, x2
    mov x6, x1
    ldp x8, x0, [x17]
    ldp x1, x27, [x17, #0x10]
    ldp x15, x29, [x17, #0x20]
    ldp x25, x26, [x17, #0x30]
    ldp x2, x3, [x17, #0x40]
    ldp x4, x5, [x17, #0x50]
    ldp x19, x20, [x17, #0x60]
    ldp x21, x22, [x17, #0x70]
    ldp q0, q1, [x17, #0xc0]
    ldp q2, q3, [x17, #0xe0]
    ldp q4, q5, [x17, #0x100]
    ldp q6, q7, [x17, #0x120]
    ldp q8, q9, [x17, #0x140]
    ldp q10, q11, [x17, #0x160]
    ldp q12, q13, [x17, #0x180]
    blr x6
hex_v2_exit:
    // A revoked inline IBC gate returns immediately after `cmp x9, x6; b.ne`,
    // so `x9 == x6` (valid guest RIP, impossible for normal exit `aux` <= 15).
    // Force a dispatcher lookup (`ExitKind::Continue`, `aux = 0`).
    cmp x9, x6
    csel x7, xzr, x7, eq
    csel x9, xzr, x9, eq
    str x6, [x17, #0x80]
    str w7, [x17, #0xa0]
    str x9, [x17, #0xa8]
    ldr x9, [sp, #0x190]
    cbz x9, .Lexit_no_lazy
    bl hex_v2_flush_flags
.Lexit_no_lazy:
    stp x8, x0, [x17]
    stp x1, x27, [x17, #0x10]
    stp x15, x29, [x17, #0x20]
    stp x25, x26, [x17, #0x30]
    stp x2, x3, [x17, #0x40]
    stp x4, x5, [x17, #0x50]
    stp x19, x20, [x17, #0x60]
    stp x21, x22, [x17, #0x70]
    stp q0, q1, [x17, #0xc0]
    stp q2, q3, [x17, #0xe0]
    stp q4, q5, [x17, #0x100]
    stp q6, q7, [x17, #0x120]
    stp q8, q9, [x17, #0x140]
    stp q10, q11, [x17, #0x160]
    stp q12, q13, [x17, #0x180]
    ldp x19, x20, [sp, #0x100]
    ldp x21, x22, [sp, #0x110]
    ldp x25, x26, [sp, #0x120]
    ldp x27, x29, [sp, #0x130]
    ldr x30, [sp, #0x140]
    ldp d8, d9, [sp, #0x150]
    ldp d10, d11, [sp, #0x160]
    ldp d12, d13, [sp, #0x170]
    ldp d14, d15, [sp, #0x180]
    add sp, sp, #0x200
    ret

// Materialise deferred x86 arithmetic flags from [sp, #0x190..0x1a8] into [x17, #0x88].
// Input: x9 = lazy_op ((kind << 2) | size_code, 4..=29, optional IMM_FLAG bit 5).
// Preserves all guest regs, x6, x7, x11, x16, x17, sp, v0..v15.
// Clobbers: x9, x10, x12, NZCV. Zero indirect jump table (`br x10`), compact 4-line L1i footprint.
hex_v2_flush_flags:
    stp x6, x7, [sp, #0x1b0]
    ldp x6, x7, [sp, #0x198]
    str xzr, [sp, #0x190]
    lsr x10, x9, #6
    tst x9, #32
    csel x7, x10, x7, ne
    and w9, w9, #31
    // Zero-shift fast paths for dominant Sub32 (14) and Sub64 (15)!
    cmp w9, #14
    b.ne .Llf_not_sub32
    subs w12, w6, w7
    ldr x9, [x17, #0x88]
    cset x10, lo
    b .Llf_pack_arith_cf_loaded
.Llf_not_sub32:
    cmp w9, #15
    b.ne .Llf_not_sub64
    subs x12, x6, x7
    ldr x9, [x17, #0x88]
    cset x10, lo
    b .Llf_pack_arith_cf_loaded
.Llf_not_sub64:
    cmp w9, #6
    b.ne .Llf_not_logic32
    ands w12, w6, w6
    b .Llf_pack_logic
.Llf_not_logic32:
    cmp w9, #7
    b.ne .Llf_not_logic64
    ands x12, x6, x6
    b .Llf_pack_logic
.Llf_not_logic64:
    cmp w9, #24
    b.hs .Llf_shift
    // Unified width shift sh = 64 - (8 << (op & 3)): 56 (8b), 48 (16b), 32 (32b), 0 (64b).
    and w12, w9, #3
    mov w10, #8
    lsl w10, w10, w12
    mov w12, #64
    sub w10, w12, w10
    lsr w9, w9, #2
    cmp w9, #3
    b.ne .Llf_not_sub
    lsl x9, x6, x10
    lsl x12, x7, x10
    subs xzr, x9, x12
    ldr x9, [x17, #0x88]
    sub x12, x6, x7
    cset x10, lo
.Llf_pack_arith_cf_loaded:
    eor x6, x6, x7
    eor x6, x6, x12
    eor x7, x12, x12, lsr #4
    eor x7, x7, x7, lsr #2
    eon x7, x7, x7, lsr #1
    ubfx x6, x6, #4, #1
    bfxil x9, x10, #0, #1
    cset x12, eq
    bfi x9, x12, #6, #1
    cset x12, mi
    bfi x9, x12, #7, #1
    cset x12, vs
    bfi x9, x12, #11, #1
    bfi x9, x7, #2, #1
    bfi x9, x6, #4, #1
    str x9, [x17, #0x88]
    ldp x6, x7, [sp, #0x1b0]
    ret
.Llf_not_sub:
    cmp w9, #1
    b.eq .Llf_logic
    cmp w9, #2
    b.eq .Llf_add
    mov x7, #1
    cmp w9, #4
    lsl x9, x6, x10
    lsl x12, x7, x10
    b.ne .Llf_dec
    adds xzr, x9, x12
    ldr x9, [x17, #0x88]
    add x12, x6, #1
    b .Llf_pack_common
.Llf_dec:
    subs xzr, x9, x12
    ldr x9, [x17, #0x88]
    sub x12, x6, #1
    b .Llf_pack_common
.Llf_logic:
    lsl x9, x6, x10
    ands xzr, x9, x9
    mov x12, x6
    b .Llf_pack_logic
.Llf_add:
    lsl x9, x6, x10
    lsl x12, x7, x10
    adds xzr, x9, x12
    ldr x9, [x17, #0x88]
    add x12, x6, x7
    cset x10, hs
    b .Llf_pack_arith_cf_loaded
.Llf_shift:
    cmp w9, #26
    b.hs .Llf_shr_sar
    cmp w9, #24
    b.ne .Llf_shl64
    neg w10, w7
    lsr w10, w6, w10
    lsl w12, w6, w7
    eor w9, w10, w12, lsr #31
    ands w12, w12, w12
    b .Llf_pack_shift
.Llf_shl64:
    neg x10, x7
    lsr x10, x6, x10
    lsl x12, x6, x7
    eor x9, x10, x12, lsr #63
    ands x12, x12, x12
    b .Llf_pack_shift
.Llf_shr_sar:
    cmp w9, #28
    b.hs .Llf_sar
    cmp w9, #26
    b.ne .Llf_shr64
    sub w10, w7, #1
    lsr w10, w6, w10
    lsr w12, w6, w7
    lsr w9, w6, #31
    ands w12, w12, w12
    b .Llf_pack_shift
.Llf_shr64:
    sub x10, x7, #1
    lsr x10, x6, x10
    lsr x12, x6, x7
    lsr x9, x6, #63
    ands x12, x12, x12
    b .Llf_pack_shift
.Llf_sar:
    cmp w9, #28
    b.ne .Llf_sar64
    sub w10, w7, #1
    lsr w10, w6, w10
    asr w12, w6, w7
    mov w9, #0
    ands w12, w12, w12
    b .Llf_pack_shift
.Llf_sar64:
    sub x10, x7, #1
    lsr x10, x6, x10
    asr x12, x6, x7
    mov x9, #0
    ands x12, x12, x12
    b .Llf_pack_shift

.Llf_pack_shift:
    ldr x6, [x17, #0x88]
    bfxil x6, x10, #0, #1
    bfi x6, x9, #11, #1
    eor x7, x12, x12, lsr #4
    eor x7, x7, x7, lsr #2
    eon x7, x7, x7, lsr #1
    cset x12, eq
    bfi x6, x12, #6, #1
    cset x12, mi
    bfi x6, x12, #7, #1
    bfi x6, x7, #2, #1
    str x6, [x17, #0x88]
    ldp x6, x7, [sp, #0x1b0]
    ret

.Llf_pack_logic:
    ldr x9, [x17, #0x88]
    eor x7, x12, x12, lsr #4
    eor x7, x7, x7, lsr #2
    eon x7, x7, x7, lsr #1
    cset x12, eq
    bfi x9, x12, #6, #1
    cset x12, mi
    bfi x9, x12, #7, #1
    bfi x9, x7, #2, #1
    bfxil x9, xzr, #0, #1
    bfi x9, xzr, #4, #1
    bfi x9, xzr, #11, #1
    str x9, [x17, #0x88]
    ldp x6, x7, [sp, #0x1b0]
    ret

.Llf_pack_common:
    eor x6, x6, x7
    eor x6, x6, x12
    ubfx x6, x6, #4, #1
    eor x7, x12, x12, lsr #4
    eor x7, x7, x7, lsr #2
    eon x7, x7, x7, lsr #1
    cset x12, eq
    bfi x9, x12, #6, #1
    cset x12, mi
    bfi x9, x12, #7, #1
    cset x12, vs
    bfi x9, x12, #11, #1
    bfi x9, x7, #2, #1
    bfi x9, x6, #4, #1
    str x9, [x17, #0x88]
    ldp x6, x7, [sp, #0x1b0]
    ret

// Fast CF-only materialisation for non-faulting register INC/DEC and ADC/SBB.
// Zero x6/x7 stack spill and zero-shift Sub32/Sub64/Sub8/Sub16/Logic/Inc/Dec fast paths!
// Preserves all guest regs, x6, x7, x11, x16, x17, sp, v0..v15. Clobbers x9, x10, x12, NZCV.
hex_v2_flush_cf:
    str xzr, [sp, #0x190]
    and w10, w9, #31
    cmp w10, #14
    b.ne .Lcf_not_sub32_fast
    ldp x10, x12, [sp, #0x198]
    tst w9, #32
    b.eq .Lcf_sub32_cmp
    lsr x12, x9, #6
.Lcf_sub32_cmp:
    subs wzr, w10, w12
.Lcf_store_lo:
    ldr x9, [x17, #0x88]
    cset x10, lo
    bfxil x9, x10, #0, #1
    str x9, [x17, #0x88]
.Lcf_done:
    ret
.Lcf_not_sub32_fast:
    cmp w10, #24
    b.hs .Lcf_shift
    // Inc/Dec (16..23) preserve CF: zero work needed!
    cmp w10, #16
    b.hs .Lcf_done
    // Logic (4..7) always clears CF = 0!
    cmp w10, #8
    b.lo .Lcf_zero
    ldp x10, x12, [sp, #0x198]
    tst w9, #32
    b.eq .Lcf_no_imm
    lsr x12, x9, #6
.Lcf_no_imm:
    and w9, w9, #31
    cmp w9, #15
    b.ne .Lcf_not_sub64
    subs xzr, x10, x12
    b .Lcf_store_lo
.Lcf_not_sub64:
    cmp w9, #12
    b.ne .Lcf_not_sub8
    lsl w10, w10, #24
    subs wzr, w10, w12, lsl #24
    b .Lcf_store_lo
.Lcf_not_sub8:
    cmp w9, #13
    b.ne .Lcf_add
    lsl w10, w10, #16
    subs wzr, w10, w12, lsl #16
    b .Lcf_store_lo
.Lcf_add:
    cmp w9, #10
    b.ne .Lcf_not_add32
    adds wzr, w10, w12
.Lcf_store_hs:
    ldr x9, [x17, #0x88]
    cset x10, hs
    bfxil x9, x10, #0, #1
    str x9, [x17, #0x88]
    ret
.Lcf_not_add32:
    cmp w9, #11
    b.ne .Lcf_not_add64
    adds xzr, x10, x12
    b .Lcf_store_hs
.Lcf_not_add64:
    cmp w9, #8
    b.ne .Lcf_add16
    lsl w10, w10, #24
    adds wzr, w10, w12, lsl #24
    b .Lcf_store_hs
.Lcf_add16:
    lsl w10, w10, #16
    adds wzr, w10, w12, lsl #16
    b .Lcf_store_hs
.Lcf_zero:
    ldr x9, [x17, #0x88]
    bfxil x9, xzr, #0, #1
    str x9, [x17, #0x88]
    ret
.Lcf_shift:
    stp x6, x7, [sp, #0x1b0]
    ldp x6, x7, [sp, #0x198]
    lsr x10, x9, #6
    tst x9, #32
    csel x7, x10, x7, ne
    and w9, w9, #31
    b .Llf_shift
