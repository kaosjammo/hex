// Shared by the ELF oracle and the ARM64EC trampoline. 0..0xff reserved
// for temporary values in complex instructions. SP never moves in JIT code.
    sub sp, sp, #0x1a0
    stp x19, x20, [sp, #0x100]
    stp x21, x22, [sp, #0x110]
    stp x25, x26, [sp, #0x120]
    stp x27, x29, [sp, #0x130]
    str x30, [sp, #0x140]
    stp d8, d9, [sp, #0x150]
    stp d10, d11, [sp, #0x160]
    stp d12, d13, [sp, #0x170]
    stp d14, d15, [sp, #0x180]
    mov x17, x0
    mov x16, x2
    mov x6, x1
    ldp x8, x0, [x17]
    ldp x1, x27, [x17, #0x10]
    ldp x15, x12, [x17, #0x20]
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
    // A revoked inline IBC gate returns with the slot address in x7.
    // x6 still holds its exact guest target. Force a dispatcher lookup.
    cmp x7, #10
    csel x7, x7, xzr, lo
    csel x9, x9, xzr, lo
    str x6, [x17, #0x80]
    str w7, [x17, #0xa0]
    str x9, [x17, #0xa8]
    stp x8, x0, [x17]
    stp x1, x27, [x17, #0x10]
    stp x15, x12, [x17, #0x20]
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
    add sp, sp, #0x1a0
    ret
