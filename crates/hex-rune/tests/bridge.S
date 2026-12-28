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
    cmp eax, 3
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
    mov byte ptr [rbx+1], 23
    mov rcx, -1
    lea rdx, [rbx+1]
    mov r8d, 1
    call [rip+__imp_FlushInstructionCache]
    test eax, eax
    jz fail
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
again:
    xor eax, eax
    // Force RBX into a pin while preserving ZF across the fault.
    mov ebx, 0x12345677
    lea ebx, [rbx+1]
fault:
    mov edx, [rax]
resume:
    cmp edx, 0x76543210
    jne fail
    dec dword ptr [rip+remaining]
    jnz again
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
    cmp [rdx+0x10], r9
    jne bad_context
    cmp [r8+0xf8], r9
    jne bad_context
    cmp qword ptr [r8+0x90], 0x12345678
    jne bad_context
    test dword ptr [r8+0x44], 0x40
    jz bad_context
    mov rax, [rip+pattern+8]
    cmp [r8+0x208], rax
    jne bad_context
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
.data
pattern: .quad 0x1234123456785678, 0xabcdabcdabcdabcd
saved: .zero 16
remaining: .long 0
written: .long 0
message: .ascii "hello\r\n"
