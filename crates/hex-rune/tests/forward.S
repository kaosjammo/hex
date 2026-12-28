.intel_syntax noprefix
.text
.global start
start:
    sub rsp, 0x28
    lea rcx, [rip+callback]
    mov edx, 40
    call [rip+__imp_forward]
    cmp eax, 41
    jne fail
    xor ecx, ecx
    mov edx, 40
    call [rip+__imp_forward]
    cmp eax, 42
    jne fail
    xor eax, eax
    jmp done
fail:
    mov eax, 44
done:
    add rsp, 0x28
    ret
callback:
    lea eax, [rcx+1]
    ret
