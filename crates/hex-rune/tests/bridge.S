// No CRT. Exercise a five-argument EC call, SIMD preservation, a translated
// fault, guest exception handling and the direct exit-thunk return.
.intel_syntax noprefix
.text
.global start
start:
    push rbx
    sub rsp, 0x40
    movdqu [rsp+0x30], xmm6
    mov eax, 1
    cpuid
    test ecx, 0x2000
    jz fail
    rdtsc
    or eax, edx
    jz fail
    xor ecx, ecx
    xgetbv
#ifdef V2
    cmp eax, 7
#else
    cmp eax, 3
#endif
    jne fail

    movdqu xmm6, [rip+pattern]
    mov ecx, -11
    call [rip+__imp_GetStdHandle]
    mov rcx, rax
    lea rdx, [rip+message]
    mov r8d, 7
    lea r9, [rip+written]
    mov qword ptr [rsp+0x20], 0
    call [rip+__imp_WriteFile]
    test eax, eax
    jz fail
    cmp dword ptr [rip+written], 7
    jne fail
    movdqu [rip+saved], xmm6
    mov rax, [rip+pattern]
    cmp rax, [rip+saved]
    jne fail
    mov rax, [rip+pattern+8]
    cmp rax, [rip+saved+8]
    jne fail

    // Change only the immediate inside a cached block and flush one byte.
    xor ecx, ecx
    mov edx, 4096
    mov r8d, 0x3000
    mov r9d, 0x40
    call [rip+__imp_VirtualAlloc]
    test rax, rax
    jz fail
    mov rbx, rax
    mov dword ptr [rbx], 0x11b8
    mov word ptr [rbx+4], 0xc300
    call rbx
    cmp eax, 17
    jne fail
#ifdef V2
    // A separate direct JMP targets the same entry as the indirect call.
    // With trace fusion off, WARD patches this edge before the rewrite.
    mov word ptr [rbx+16], 0xeeeb
    lea rax, [rbx+16]
    call rax
    cmp eax, 17
    jne fail
    call rbx
    cmp eax, 17
    jne fail
#endif
    mov byte ptr [rbx+1], 23
    mov rcx, -1
    lea rdx, [rbx+1]
    mov r8d, 1
    call [rip+__imp_FlushInstructionCache]
    test eax, eax
    jz fail
#ifdef V2
    lea rax, [rbx+16]
    call rax
    cmp eax, 23
    jne fail
#endif
    call rbx
    cmp eax, 23
    jne fail
#ifdef FAULT
    mov ecx, 1
    lea rdx, [rip+handler]
    call [rip+__imp_AddVectoredExceptionHandler]
    test rax,rax
    jz fail
    mov dword ptr [rip+remaining], 12
#ifdef V2
    // Preserve the native caller's non-volatiles around the pressure test.
    .set pos,0
    .irp r,rbp,rsi,rdi,r12,r13,r14,r15
        mov [rip+old+pos],\r
        .set pos,pos+8
    .endr
    .irp n,7,8,9,10,11,12,13,14,15
        movdqu [rip+old+pos],xmm\n
        .set pos,pos+16
    .endr
#endif
again:
#ifdef V2
    mov [rip+expected+32],rsp
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        movdqu xmm\n,[rip+vectors+16*\n]
    .endr
    .set pos,0
    .irp r,rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8,r9,r10,r11,r12,r13,r14,r15
        .if pos != 32
            mov \r,[rip+expected+pos]
        .endif
        .set pos,pos+8
    .endr
    // A defined, non-trivial arithmetic flag pattern. MOV preserves flags.
    mov eax,0x7fffffff
    add eax,1
    mov eax,0
#else
    xor eax, eax
    // Force RBX into a pin while preserving ZF across the fault.
    mov ebx, 0x12345677
    lea ebx, [rbx+1]
#endif
fault:
#ifdef XADD_FAULT
    xadd dword ptr [rip+protected_word],edx
#else
    mov edx, [rax]
#endif
resume:
    cmp edx, 0x76543210
    jne fail
    dec dword ptr [rip+remaining]
    jnz again
#ifdef V2
    .set pos,0
    .irp r,rbp,rsi,rdi,r12,r13,r14,r15
        mov \r,[rip+old+pos]
        .set pos,pos+8
    .endr
    .irp n,7,8,9,10,11,12,13,14,15
        movdqu xmm\n,[rip+old+pos]
        .set pos,pos+16
    .endr
#endif
#endif
    xor eax, eax
    jmp done
fail:
    mov eax, 42
done:
    movdqu xmm6, [rsp+0x30]
    add rsp, 0x40
    pop rbx
    ret
#ifdef FAULT
handler:
    mov rdx, [rcx]
    mov r8, [rcx+8]
    lea r9, [rip+fault]
    cmp dword ptr [rdx], 0xc0000005
    jne bad_context
#ifdef XADD_FAULT
    cmp qword ptr [rdx+0x20],1
    jne bad_context
#endif
    cmp [rdx+0x10], r9
    jne bad_context
    cmp [r8+0xf8], r9
    jne bad_context
#ifdef V2
    mov eax,[r8+0x44]
    and eax,0xed7
    cmp eax,0xa96
    jne bad_context
    lea rdx,[rip+expected]
    xor ecx,ecx
1:
    mov rax,[rdx+rcx]
    cmp [r8+rcx+0x78],rax
    jne bad_context
    add ecx,8
    cmp ecx,128
    jne 1b
    lea rdx,[rip+vectors]
    xor ecx,ecx
2:
    mov rax,[rdx+rcx]
    cmp [r8+rcx+0x1a0],rax
    jne bad_context
    add ecx,8
    cmp ecx,256
    jne 2b
#else
    cmp qword ptr [r8+0x90], 0x12345678
    jne bad_context
    test dword ptr [r8+0x44], 0x40
    jz bad_context
    mov rax, [rip+pattern+8]
    cmp [r8+0x208], rax
    jne bad_context
#endif
    mov qword ptr [r8+0x88], 0x76543210
    lea r9, [rip+resume]
    mov [r8+0xf8], r9
    mov eax, -1
    ret
bad_context:
    sub rsp, 0x28
    mov ecx, 43
    call [rip+__imp_ExitProcess]
#endif
#ifdef XADD_FAULT
.p2align 2
protected_word: .long 0x55aa33cc
#endif
.data
pattern: .quad 0x1234123456785678, 0xabcdabcdabcdabcd
saved: .zero 16
remaining: .long 0
written: .long 0
message: .ascii "hello\r\n"

#if defined(FAULT) && defined(V2)
.p2align 4
old: .zero 208
expected:
    .quad 0
    .set i,1
    .rept 15
        .quad 0x13579bdf24680000+i
        .set i,i+1
    .endr
vectors:
    .set i,0
    .rept 16
        .quad 0x9876543210000000+i,0xfedcba9800000000+i
        .set i,i+1
    .endr
#endif
