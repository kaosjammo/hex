// Win64 x86-64 SMC fixture. Build with x86_64-w64-mingw32-clang -O2
// -nostdlib -Wl,-e,start mem_stress.c -lkernel32 -o mem_stress.exe
#include <windows.h>

enum { blocks = 8192, stride = 16, passes = 128 };
typedef DWORD (WINAPI *block_fn)(void);

DWORD WINAPI start(void)
{
    const SIZE_T size = blocks * stride;
    BYTE *arena = VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!arena) return 1;

    DWORD result = 0;
    for (DWORD pass = 0; pass < passes; ++pass) {
        DWORD old;
        if (pass && !VirtualProtect(arena, size, PAGE_READWRITE, &old)) {
            result = 2;
            break;
        }
        for (DWORD i = 0; i < blocks; ++i) {
            BYTE *code = arena + i * stride;
            DWORD value = pass * blocks + i;
            code[0] = 0xb8; // mov eax, imm32
            code[1] = (BYTE)value;
            code[2] = (BYTE)(value >> 8);
            code[3] = (BYTE)(value >> 16);
            code[4] = (BYTE)(value >> 24);
            code[5] = 0xc3; // ret
        }
        if (!VirtualProtect(arena, size, PAGE_EXECUTE_READ, &old) ||
            !FlushInstructionCache(GetCurrentProcess(), arena, size)) {
            result = 3;
            break;
        }
        for (DWORD i = 0; i < blocks; ++i) {
            block_fn run = (block_fn)(arena + i * stride);
            if (run() != pass * blocks + i) {
                result = 4; // stale translation or corrupt return value
                break;
            }
        }
        if (result) break;
    }
    if (!VirtualFree(arena, 0, MEM_RELEASE)) return 5;
    return result;
}
