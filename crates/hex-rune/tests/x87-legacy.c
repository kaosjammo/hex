// Ryzen-specific legacy encodings. Compare state images across native
// x86-64 Linux and the translated Windows guest, excluding addresses.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void probe(unsigned depth, unsigned slot) {
    unsigned char image[108];
    unsigned pops = 8 - depth;
    // FS and GS prefixes on register operations must not add a memory
    // access. The legacy controls must leave the saved opcode untouched.
#define RUN(second) __asm__ volatile( \
        "fninit; .rept 4; fldpi; fldz; .endr; " \
        "testl %[n], %[n]; jz 2f; " \
        "1: fstp %%st(0); decl %[n]; jnz 1b; " \
        "2: .byte 0x64,0xd9,0xe5; .byte 0x65,0xd9," second "; " \
        ".byte 0xdb,0xe0,0xdb,0xe1,0xdb,0xe4; fnsave %[env]" \
        : [env] "=m"(image), [n] "+&r"(pops) :: "memory", "cc", \
          "st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", "st(6)", "st(7)")
    switch (slot) {
    case 0: RUN("0xd8"); break;
    case 1: RUN("0xd9"); break;
    case 2: RUN("0xda"); break;
    case 3: RUN("0xdb"); break;
    case 4: RUN("0xdc"); break;
    case 5: RUN("0xdd"); break;
    case 6: RUN("0xde"); break;
    default: RUN("0xdf"); break;
    }
    unsigned char record[88];
    for (unsigned j = 0; j < 3; ++j) memcpy(record + 2*j, image + 4*j, 2);
    memcpy(record + 6, image + 18, 2);
    memcpy(record + 8, image + 28, 80);
    const char *digits = "0123456789abcdef";
    char hex[177];
    for (unsigned j = 0; j < sizeof record; ++j) {
        hex[2*j] = digits[record[j] >> 4];
        hex[2*j+1] = digits[record[j] & 15];
    }
    hex[176] = 0;
    printf("LEGACY %u %u %s\n", depth, slot, hex);
}

int main(void) {
    for (unsigned depth = 0; depth <= 8; ++depth)
        for (unsigned slot = 0; slot < 8; ++slot)
            probe(depth, slot);
    return ferror(stdout);
}
