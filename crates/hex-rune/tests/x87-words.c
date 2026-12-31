// Successful no-wait stores on ordinary RAM. Exercise every control word
// and a permutation of all status words, including pending exceptions.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static _Alignas(4096) unsigned char area[5 * 4096];
static const unsigned offsets[] = {2, 254, 4088, 8184};

static int probe(unsigned placement, unsigned i) {
    unsigned char *base = area + 8192;
    if (placement < 4)
        base -= offsets[placement] + 1; // That word straddles two writable pages.
    else
        base += placement - 4; // Aligned or odd without a split.
    for (unsigned j = 0; j < 4; ++j)
        memset(base + offsets[j] - 1, 0xa5, 4);
    uint32_t env[7] = {i, (i * 47963 + 11) & 65535, 0xffff};
    _Alignas(16) uint16_t state[256];
    unsigned char add = (i & 1) ? 127 : 255;
    unsigned char carry, overflow;
    __asm__ volatile(
        "fninit; fldenv %[env]; addb $1,%[add]; "
        "fnstcw 2(%[base]); fnstsw 254(%[base]); "
        "fnstcw 4088(%[base]); fnstsw 8184(%[base]); "
        "setc %[carry]; seto %[overflow]; fxsave64 %[state]; fninit"
        : [add] "+&q"(add), [carry] "=qm"(carry), [overflow] "=qm"(overflow), [state] "=m"(state)
        : [env] "m"(env), [base] "r"(base) : "memory", "cc");
    if (carry != !(i & 1) || overflow != (i & 1))
        return 1;
    for (unsigned j = 0; j < 4; ++j) {
        const unsigned char *p = base + offsets[j];
        if (p[-1] != 0xa5 || p[2] != 0xa5 || (p[0] | p[1] << 8) != state[j & 1])
            return 2;
    }
    printf("WORDS %u %u %04x %04x\n", placement, i, (unsigned)state[0], (unsigned)state[1]);
    return 0;
}

int main(void) {
    if ((uintptr_t)area & 4095)
        return 3;
    for (unsigned p = 0; p < 6; ++p)
        for (unsigned i = 0; i < 65536; ++i) {
            int status = probe(p, i);
            if (status)
                return status;
        }
    return ferror(stdout);
}
