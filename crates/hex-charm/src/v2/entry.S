// Shared by the ELF oracle and the ARM64EC trampoline.
// x16 points to ibc[0]; [x16, #-0x80 .. #-0x01] holds the 128-byte V2ThreadCtx header:
//   [x16, #-0x80] = lazy_op (0 = canonical GuestState.rflags)
//   [x16, #-0x78] = lazy_lhs (or result for Logic)
//   [x16, #-0x70] = lazy_rhs
//   [x16, #-0x68] = &hex_v2_flush_flags
//   [x16, #-0x60] = &hex_v2_flush_cf
//   [x16, #-0x58] = img_anchor (also resident in x11 throughout JIT code)
//   [x16, #-0x50] = &hex_v2_ret_ibc
//   [x16, #-0x48] = &hex_v2_exit
//   [x16, #-0x40] = ras_base_sp (saved callee-save sp for hex_v2_exit)
//   [x16, #-0x38] = ras_top_sp (initial 2 KiB-aligned - 16 RAS sp)
//   [x16, #-0x30] = &hex_v2_ras_mismatch
//   [x16, #-0x28] = scratch LR save across flush calls
//   [x16, #-0x20] = x6, x7 spill inside hex_v2_flush_flags
//   [x16, #-0x10] = 16-byte aligned q13 spill (isa.rs)
// SP is reserved exclusively for a 64-deep Hardware RAS stack (BL/BLR -> RET).
    sub sp, sp, #0x100
    stp x19, x20, [sp, #0x00]
    stp x21, x22, [sp, #0x10]
    stp x25, x26, [sp, #0x20]
    stp x27, x29, [sp, #0x30]
    str x30, [sp, #0x40]
    stp d8, d9, [sp, #0x50]
    stp d10, d11, [sp, #0x60]
    stp d12, d13, [sp, #0x70]
    stp d14, d15, [sp, #0x80]
    mov x17, x0
    mov x16, x2
    mov x6, x1
    // Save outer frame's (ras_base_sp, ras_top_sp) for nested ExitToX64 callbacks.
    ldp x9, x10, [x16, #-0x40]
    stp x9, x10, [sp, #0x90]
    // Lazy hardware FPCR/FPSR: save host state and sync guest MXCSR rounding/FTZ once on entry.
    mrs x9, fpcr
    mrs x10, fpsr
    stp x9, x10, [sp, #0xa0]
    ldr w12, [x17, #0xa4]
    mov x10, xzr
    ubfx x8, x12, #13, #1
    bfi x10, x8, #23, #1
    ubfx x8, x12, #14, #1
    bfi x10, x8, #22, #1
    ubfx x8, x12, #15, #1
    bfi x10, x8, #24, #1
    cmp x10, x9
    b.eq .Lenter_fpcr_ok
    msr fpcr, x10
.Lenter_fpcr_ok:
    ldr x10, [sp, #0xa8]
    cbz x10, .Lenter_fpsr_ok
    msr fpsr, xzr
.Lenter_fpsr_ok:
    stur xzr, [x16, #-0x80]
    adr x9, hex_v2_flush_flags
    adr x10, hex_v2_flush_cf
    stp x9, x10, [x16, #-0x68]
    mov x11, x3
    adr x10, hex_v2_ret_ibc
    stp x3, x10, [x16, #-0x58]
    adr x9, hex_v2_exit
    mov x10, sp
    stp x9, x10, [x16, #-0x48]
    // Align sp down to 4 KiB boundary minus 16 -> sp & 0xfff == 0xff0 (bit 11 == 1).
    // Up to 128 RAS pushes (2048 B) keep bit 11 == 1; depth 128 flips bit 11 -> 0.
    and x10, x10, #-4096
    sub sp, x10, #16
    mov x9, sp
    adr x10, hex_v2_ras_mismatch
    stp x9, x10, [x16, #-0x38]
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
    adr x30, hex_v2_ret_ibc
    br x6

// Depth-0 / fallback guest RET target (`x30` at base of RAS stack).
// Input: x6 = popped guest return RIP. Preserves x30 == &hex_v2_ret_ibc.
hex_v2_ret_ibc:
    eor x9, x6, x6, lsr #11
    and x9, x9, #0x7ff
    add x12, x16, x9, lsl #5
    ldp x9, x10, [x12]
    cmp x9, x6
    b.ne .Lret_ibc_way1
    br x10
.Lret_ibc_way1:
    ldp x9, x10, [x12, #16]
    cmp x9, x6
    b.ne .Lret_ibc_miss
    br x10
.Lret_ibc_miss:
    mov x7, #2
    mov x9, #0
    b hex_v2_exit

// Hardware RAS mismatch handler: invoked when a caller landing pad pops
// (x30, x9) and sees guest return RIP x6 != x9 (e.g. `call +0; pop`, longjmp,
// or recursion > 64). Scan up to 3 enclosing RAS frames to re-sync cheaply,
// otherwise reset RAS to depth 0 and dispatch via IBC.
hex_v2_ras_mismatch:
    ldur x12, [x16, #-0x38]
    mov x9, sp
    cmp x9, x12
    b.hs .Lras_reset
    ldr x10, [sp, #8]
    cmp x10, x6
    b.eq .Lras_resync
    ldp x30, x9, [sp], #16
    mov x9, sp
    cmp x9, x12
    b.hs .Lras_reset
    ldr x10, [sp, #8]
    cmp x10, x6
    b.eq .Lras_resync
    ldp x30, x9, [sp], #16
    mov x9, sp
    cmp x9, x12
    b.hs .Lras_reset
    ldr x10, [sp, #8]
    cmp x10, x6
    b.eq .Lras_resync
.Lras_reset:
    mov sp, x12
    adr x30, hex_v2_ret_ibc
    b hex_v2_ret_ibc
.Lras_resync:
    br x30

    // A stable relative call slot. Cached translations contain no DLL addresses.
    b hex_v2_x87
hex_v2_exit:
    // Unwind any active RAS frames instantaneously by restoring saved callee-save sp.
    ldur x10, [x16, #-0x40]
    mov sp, x10
    str x6, [x17, #0x80]
    str w7, [x17, #0xa0]
    str x9, [x17, #0xa8]
    ldur x9, [x16, #-0x80]
    cbz x9, .Lexit_no_lazy
    bl hex_v2_flush_flags
.Lexit_no_lazy:
    // Merge accumulated hardware FPSR sticky flags into GuestState.mxcsr and restore host FPCR/FPSR.
    mrs x9, fpsr
    tst x9, #0xff
    b.eq .Lexit_fpsr_clean
    ldr w10, [x17, #0xa4]
    and x12, x9, #1
    orr w10, w10, w12
    and x12, x9, #0x1e
    orr w10, w10, w12, lsl #1
    ubfx x12, x9, #7, #1
    orr w10, w10, w12, lsl #1
    str w10, [x17, #0xa4]
.Lexit_fpsr_clean:
    ldp x10, x12, [sp, #0xa0]
    mrs x9, fpcr
    cmp x9, x10
    b.eq .Lexit_fpcr_ok
    msr fpcr, x10
.Lexit_fpcr_ok:
    mrs x9, fpsr
    cmp x9, x12
    b.eq .Lexit_fpsr_ok
    msr fpsr, x12
.Lexit_fpsr_ok:
    // Restore outer frame's (ras_base_sp, ras_top_sp) in case of nested callback.
    ldp x9, x10, [sp, #0x90]
    stp x9, x10, [x16, #-0x40]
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
    ldp x19, x20, [sp, #0x00]
    ldp x21, x22, [sp, #0x10]
    ldp x25, x26, [sp, #0x20]
    ldp x27, x29, [sp, #0x30]
    ldr x30, [sp, #0x40]
    ldp d8, d9, [sp, #0x50]
    ldp d10, d11, [sp, #0x60]
    ldp d12, d13, [sp, #0x70]
    ldp d14, d15, [sp, #0x80]
    add sp, sp, #0x100
    ret

// Materialise deferred x86 arithmetic flags from [x16, #-0x80..-0x68] into [x17, #0x88].
// Input: x9 = lazy_op ((kind << 2) | size_code, 4..=29, optional IMM_FLAG bit 5).
// Preserves all guest regs, x6, x7, x11, x16, x17, sp, v0..v15.
// Clobbers: x9, x10, x12, NZCV. Zero indirect jump table (`br x10`), compact 4-line L1i footprint.
hex_v2_flush_flags:
    stp x6, x7, [x16, #-0x20]
    ldp x6, x7, [x16, #-0x78]
    stur xzr, [x16, #-0x80]
    tbnz x9, #63, .Llf_with_ovr
.Llf_no_ovr:
    tst x9, #32
    b.eq .Llf_no_imm
    lsr x10, x9, #7
    tst x9, #64
    cneg x7, x10, ne
.Llf_no_imm:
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
    ldp x6, x7, [x16, #-0x20]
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
    cmp w9, #30
    b.eq .Llf_fpcmp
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
.Llf_fpcmp:
    ldr x9, [x17, #0x88]
    mov x12, #0x8d5
    bic x9, x9, x12
    ubfx x10, x6, #28, #1
    ubfx x12, x6, #31, #1
    orr x12, x12, x10
    orr x9, x9, x12
    orr x9, x9, x10, lsl #2
    ubfx x12, x6, #30, #1
    orr x12, x12, x10
    orr x9, x9, x12, lsl #6
    str x9, [x17, #0x88]
    ldp x6, x7, [x16, #-0x20]
    ret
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
    ldp x6, x7, [x16, #-0x20]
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
    ldp x6, x7, [x16, #-0x20]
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
    ldp x6, x7, [x16, #-0x20]
    ret

.Llf_with_ovr:
    // Save original lazy_op (bits [63:60] = [ovr_en, cf_only, CF, OF]) and LR in
    // dead lazy_lhs/lazy_rhs slots (lazy_op is already cleared to 0).
    stp x9, x30, [x16, #-0x78]
    and x9, x9, #0x0fffffffffffffff
    bl .Llf_no_ovr
    ldp x9, x30, [x16, #-0x78]
    ldr x10, [x17, #0x88]
    ubfx x12, x9, #61, #1
    bfxil x10, x12, #0, #1
    tbnz x9, #62, .Llf_ovr_store
    ubfx x12, x9, #60, #1
    bfi x10, x12, #11, #1
.Llf_ovr_store:
    str x10, [x17, #0x88]
    ret

// Fast CF-only materialisation for non-faulting register INC/DEC and ADC/SBB.
// Preserves all guest regs, x6, x7, x11, x16, x17, sp, v0..v15. Clobbers x9, x10, x12, NZCV.
hex_v2_flush_cf:
    stur xzr, [x16, #-0x80]
    tbz x9, #63, .Lcf_no_ovr
    ldr x10, [x17, #0x88]
    ubfx x12, x9, #61, #1
    bfxil x10, x12, #0, #1
    str x10, [x17, #0x88]
    ret
.Lcf_no_ovr:
    and w10, w9, #31
    cmp w10, #14
    b.ne .Lcf_not_sub32_fast
    ldp x10, x12, [x16, #-0x78]
    tst w9, #32
    b.eq .Lcf_sub32_cmp
    lsr x12, x9, #7
    tst w9, #64
    cneg x12, x12, ne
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
    ldp x10, x12, [x16, #-0x78]
    tst w9, #32
    b.eq .Lcf_no_imm
    lsr x12, x9, #7
    tst w9, #64
    cneg x12, x12, ne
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
    stp x6, x7, [x16, #-0x20]
    ldp x6, x7, [x16, #-0x78]
    lsr x10, x9, #7
    tst x9, #32
    csel x7, x10, x7, ne
    and w9, w9, #31
    b .Llf_shift

// The private x87 call preserves all live guest registers, including upper
// vector halves, the guest EA and the hardware return stack. x6 is the
// descriptor, x7/x9 are input bits. x6/x7 return staged store data.
hex_v2_x87:
    sub sp, sp, #0x180
    stp x0, x1, [sp]
    stp x2, x3, [sp, #0x10]
    stp x4, x5, [sp, #0x20]
    stp x8, x11, [sp, #0x30]
    stp x12, x15, [sp, #0x40]
    stp x16, x17, [sp, #0x50]
    str x30, [sp, #0x60]
    mrs x10, fpsr
    str x10, [sp, #0x68]
    stp q0, q1, [sp, #0x80]
    stp q2, q3, [sp, #0xa0]
    stp q4, q5, [sp, #0xc0]
    stp q6, q7, [sp, #0xe0]
    stp q8, q9, [sp, #0x100]
    stp q10, q11, [sp, #0x120]
    stp q12, q13, [sp, #0x140]
    stp q14, q15, [sp, #0x160]
    mov x0, x17
    mov x1, x6
    mov x2, x7
    mov x3, x9
    bl hex_v2_x87_rust
    ldp x0, x1, [sp]
    ldp x2, x3, [sp, #0x10]
    ldp x4, x5, [sp, #0x20]
    ldp x8, x11, [sp, #0x30]
    ldp x12, x15, [sp, #0x40]
    ldp x16, x17, [sp, #0x50]
    ldp x30, x10, [sp, #0x60]
    msr fpsr, x10
    ldp q0, q1, [sp, #0x80]
    ldp q2, q3, [sp, #0xa0]
    ldp q4, q5, [sp, #0xc0]
    ldp q6, q7, [sp, #0xe0]
    ldp q8, q9, [sp, #0x100]
    ldp q10, q11, [sp, #0x120]
    ldp q12, q13, [sp, #0x140]
    ldp q14, q15, [sp, #0x160]
    ldr x6, [x17, #0x310]
    ldr x7, [x17, #0x318]
    str xzr, [x17, #0x310]
    str xzr, [x17, #0x318]
    add sp, sp, #0x180
    ret

hex_v2_x87_rust:
