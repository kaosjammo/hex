// Exercise guest memory faults, pending exceptions within a window and
// rejected state images. Check the guest RIP, x87 state and resumed value.
.intel_syntax noprefix
.text
.macro expect fault, resume, cw, sw, se, sig, code=0xc0000005
    lea rax,[rip+\fault]
    mov [rip+expected_ip],rax
    lea rax,[rip+\resume]
    mov [rip+resume_ip],rax
    mov word ptr [rip+expected_cw],\cw
    mov word ptr [rip+expected_sw],\sw
    mov word ptr [rip+expected_se],\se
    mov rax,\sig
    mov [rip+expected_sig],rax
    mov dword ptr [rip+expected_code],\code
.endm
.macro location origin, op, disp
    lea rax,[rip+\origin]
    mov [rip+origin_ip],rax
    mov word ptr [rip+origin_op],\op
    xor eax,eax
    .if \disp
        lea rax,[rsp+\disp]
    .endif
    mov [rip+origin_dp],rax
.endm
.globl start
start:
    sub rsp, 0x28
    mov ecx, 1
    lea rdx, [rip+handler]
    call [rip+__imp_AddVectoredExceptionHandler]
    test rax,rax
    mov r10d,13
    jz failed
    xor ecx,ecx
    mov edx,0x20000
    mov r8d,0x3000
    mov r9d,4
    call [rip+__imp_VirtualAlloc]
    test rax,rax
    mov r10d,20
    jz failed
    mov [rip+allocation],rax
    lea rcx,[rax+0x1f000]
    mov edx,4096
    mov r8d,1
    lea r9,[rip+protection]
    call [rip+__imp_VirtualProtect]
    test eax,eax
    mov r10d,28
    jz failed
    mov [rip+saved],rsp
    mov rax,[rip+allocation]
    lea rsp,[rax+0x1ef00]
    mov rax,0x3ff4000000000000
    mov [rsp+32],rax
    mov rax,0x3fd0000000000000
    mov [rsp+40],rax
    location prior_bad_read,0x544,32
    expect bad_read,after_read,0x37f,0x3800,0x3fff,0xa000000000000000
    fninit
prior_bad_read:
    fld qword ptr [rsp+32]
bad_read:
    fld qword ptr [rsp+256]
    faddp
    fstp qword ptr [rsp+48]
    mov r10d,42
    jmp failed
after_read:
    fstp qword ptr [rsp+48]
    // The handler replaced the first load. Replaying it here would undo the edit.
    mov rax,0x3ffa000000000000
    cmp [rsp+48],rax
    mov r10d,47
    jne failed
    location prior_bad_write,0x1fa,40
    expect bad_write,after_write,0x37f,0x3800,0x3fff,0xc000000000000000
    fninit
    fld qword ptr [rsp+32]
    fld qword ptr [rsp+40]
    faddp
    fld st(0)
    fmulp
prior_bad_write:
    fsqrt
bad_write:
    fstp qword ptr [rsp+256]
    mov r10d,57
    jmp failed
after_write:
    fstp qword ptr [rsp+48]
    mov rax,0x3ff8000000000000
    cmp [rsp+48],rax
    mov r10d,62
    jne failed
    // The first operand is +0. It must be distinguished from an empty shadow.
    location prior_zero_read,0x544,32
    expect zero_read,after_zero,0x37f,0x3800,0,0
    fninit
    mov qword ptr [rsp+32],0
prior_zero_read:
    fld qword ptr [rsp+32]
zero_read:
    fld qword ptr [rsp+256]
    faddp
    fstp qword ptr [rsp+48]
    mov r10d,101
    jmp failed
after_zero:
    fstp qword ptr [rsp+48]
    cmp qword ptr [rsp+48],0
    mov r10d,102
    jne failed

    // Unmasked DE on the first load precedes the second load's page fault.
    location prior_pending_read,0x544,32
    expect pending_read,after_pending,0x37d,0xb882,0x3bcd,0x8000000000000000,0xc000008d
    fninit
    fldcw [rip+expected_cw]
    mov qword ptr [rsp+32],1
prior_pending_read:
    fld qword ptr [rsp+32]
pending_read:
    fld qword ptr [rsp+256]
    faddp
    fstp qword ptr [rsp+48]
    mov r10d,103
    jmp failed
after_pending:
    fnclex
    fstp qword ptr [rsp+48]
    cmp qword ptr [rsp+48],1
    mov r10d,104
    jne failed

    // Preserve bits below binary64 precision during a signed store fault.
    location prior_signed_write,0x6c1,40
    expect signed_write,after_signed,0xb7f,0x3820,0xbfff,0xa000000000000008
    fninit
    fldcw [rip+expected_cw]
    fldpi
    fstp qword ptr [rsp+48]
    mov rax,0xbff4000000000000
    mov [rsp+32],rax
    mov rax,0xbc30000000000000
    mov [rsp+40],rax
    fld qword ptr [rsp+32]
    fld qword ptr [rsp+40]
prior_signed_write:
    faddp
signed_write:
    fstp qword ptr [rsp+256]
    mov r10d,105
    jmp failed
after_signed:
    fstp tbyte ptr [rsp+48]
    mov rax,[rip+expected_sig]
    cmp [rsp+48],rax
    mov r10d,106
    jne failed

    // A sticky denormal rounds the sum upwards. The failing store
    // must expose the arithmetic C1 before a successful FSTP clears it.
    location prior_denormal,0x6c1,40
    expect denormal_write,after_denormal,0xa7f,0x3a22,0x3fff,0xa000000000000800
    fninit
    fldcw [rip+expected_cw]
    mov rax,0x3ff4000000000000
    mov [rsp+32],rax
    mov qword ptr [rsp+40],1
    fld1
    fadd qword ptr [rsp+40]
    fstp qword ptr [rsp+48]
    fld qword ptr [rsp+32]
    fld qword ptr [rsp+40]
prior_denormal:
    faddp
denormal_write:
    fstp qword ptr [rsp+256]
    mov r10d,117
    jmp failed
after_denormal:
    fstp qword ptr [rsp+48]
    mov rax,0x3ff4000000000001
    cmp [rsp+48],rax
    mov r10d,118
    jne failed

    // An arithmetic memory operand can fault after the first FLD.
    location prior_mem_read,0x544,32
    expect mem_read,after_mem_read,0x27f,0x3800,0x3fff,0xa000000000000000
    fninit
    fldcw [rip+expected_cw]
    mov rax,0x3ff4000000000000
    mov [rsp+32],rax
prior_mem_read:
    fld qword ptr [rsp+32]
mem_read:
    fadd qword ptr [rsp+256]
    fstp qword ptr [rsp+48]
    mov r10d,119
    jmp failed
after_mem_read:
    fstp qword ptr [rsp+48]
    mov rax,0x3ff4000000000000
    cmp [rsp+48],rax
    mov r10d,120
    jne failed

    // Force a sticky-PE memory division and interrupt before the pop.
    location prior_mem_store,0x474,40
    expect mem_store,after_mem_store,0x27f,0x3820,0x3ffd,0xaaaaaaaaaaaaa800
    fninit
    fldcw [rip+expected_cw]
    fldpi
    fstp qword ptr [rsp+48]
    mov rax,0x3ff0000000000000
    mov [rsp+32],rax
    mov rax,0x4008000000000000
    mov [rsp+40],rax
    fld qword ptr [rsp+32]
prior_mem_store:
    fdiv qword ptr [rsp+40]
mem_store:
    fstp qword ptr [rsp+256]
    mov r10d,121
    jmp failed
after_mem_store:
    // FLDCW unmasks PE. The next waiting instruction must trap before
    // attempting its inaccessible load, retaining FDIV as the origin.
    expect pending_control,after_control,0x25f,0xb8a0,0x3ffd,0xaaaaaaaaaaaaa800,0xc000008f
    mov word ptr [rsp+64],0x25f
    fldcw [rsp+64]
pending_control:
    fld qword ptr [rsp+256]
    fld qword ptr [rsp+40]
    faddp
    fstp qword ptr [rsp+48]
    mov r10d,122
    jmp failed
after_control:
    fnclex
    fstp qword ptr [rsp+48]
    mov rax,0x3fd5555555555555
    cmp [rsp+48],rax
    mov r10d,123
    jne failed

    location prior_fx,0x1e8,0
    fninit
prior_fx:
    fld1
    mov rax,0x1122334455667788
    movq xmm15,rax
    fxsave64 [rsp-1024]
    expect late_fault,after_late,0x37f,0x3800,0x3fff,0x8000000000000000
late_fault:
    fxrstor64 [rsp-128]
    mov r10d,107
    jmp failed
after_late:
    expect invalid_mxcsr,after_invalid,0x37f,0x3800,0x3fff,0x8000000000000000
    mov dword ptr [rsp-1000],0x80000000
invalid_mxcsr:
    fxrstor64 [rsp-1024]
    mov r10d,108
    jmp failed
after_invalid:
    expect bad_alignment,after_alignment,0x37f,0x3800,0x3fff,0x8000000000000000
bad_alignment:
    fxsave [rsp-1023]
    mov r10d,109
    jmp failed
after_alignment:
    movq rcx,xmm15
    mov rax,0x1122334455667788
    cmp rax,rcx
    mov r10d,110
    jne failed
    fstp qword ptr [rsp+48]
    mov rax,0x3ff0000000000000
    cmp [rsp+48],rax
    mov r10d,111
    jne failed
    mov rsp,[rip+saved]
    xor eax,eax
    add rsp,0x28
    ret
handler:
    mov rdx,[rcx]
    mov r8,[rcx+8]
    mov eax,[rip+expected_code]
    cmp dword ptr [rdx],eax
    mov r10d,71
    jne failed
    mov r9,[rdx+0x10]
    cmp [r8+0xf8],r9
    mov r10d,74
    jne failed
    cmp [rip+expected_ip],r9
    mov r10d,75
    jne failed
    mov rax,[rip+origin_ip]
    cmp [r8+0x108],rax
    mov r10d,114
    jne failed
    mov rax,[rip+origin_dp]
    cmp [r8+0x110],rax
    mov r10d,115
    jne failed
    mov ax,[rip+origin_op]
    cmp [r8+0x106],ax
    mov r10d,116
    jne failed
    mov eax,[rip+expected_cw]
    cmp [r8+0x100],eax
    mov r10d,76
    jne failed
    cmp byte ptr [r8+0x104],0x80
    mov r10d,80
    jne failed
    mov ax,[rip+expected_se]
    cmp [r8+0x128],ax
    mov r10d,82
    jne failed
    mov rax,[rip+expected_sig]
    cmp [r8+0x120],rax
    mov r10d,97
    jne failed
    lea rax,[rip+bad_read]
    cmp r9,rax
    jne 1f
    mov rax,0xd000000000000000
    mov [r8+0x120],rax
1:
    mov rcx,[rip+resume_ip]
    mov [r8+0xf8],rcx
    mov eax,-1
    ret
failed:
    sub rsp,0x28
    mov ecx,r10d
    call [rip+__imp_ExitProcess]
.data
saved: .quad 0
allocation: .quad 0
protection: .long 0

expected_ip: .quad 0
resume_ip: .quad 0
expected_sig: .quad 0
expected_code: .long 0
expected_cw: .short 0
expected_sw: .short 0
expected_se: .short 0
origin_ip: .quad 0
origin_dp: .quad 0
origin_op: .short 0
