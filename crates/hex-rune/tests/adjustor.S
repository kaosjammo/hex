// Synthetic EC adjustor entry. Forward to a guest callback or a second
// native entry through the pointer that Wine installs for DispatchJump.
.text
.globl "#hex_start"
"#hex_start":
    mov w0, #1
    ret
.Lforward:
    mov x9, x0
    mov x0, x1
    cbnz x9, .Ljump
    adr x9, .Lnative
.Ljump:
    adrp x16, __os_arm64x_x64_jump
    ldr x16, [x16, :lo12:__os_arm64x_x64_jump]
    br x16
    .long .Lforward - .Lbody
.globl "#forward"
"#forward":
.Lbody:
    brk #1
.Lentry:
    stp x29, x30, [sp, #-16]!
    blr x9
    mov x8, x0
    ldp x29, x30, [sp], #16
    adrp x16, __os_arm64x_dispatch_ret
    ldr x16, [x16, :lo12:__os_arm64x_dispatch_ret]
    br x16
    .long .Lentry - .Lnative
.Lnative:
    add x0, x0, #2
    ret
