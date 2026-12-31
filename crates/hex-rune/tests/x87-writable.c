// Validate normal completion at every writable split position.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

_Alignas(4096) static unsigned char region[8192];
static const unsigned char one[] = {0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f};

int main(void) {
    unsigned count = 0;
    unsigned char result[10];
    for (unsigned op = 0; op < 7; op++) {
        const unsigned size[] = {10, 10, 14, 28, 94, 108, 512};
        unsigned width = size[op];
        for (unsigned n = 0; n <= width; n += op == 6 ? 16 : 1) {
            unsigned char *dest = region + 4096 - n;
            memset(dest - 16, 0xa5, width + 32);
            memset(result, 0xcc, 10);
            uint16_t status = 0, check = 0, cw = 0x27f;
#define TEST(code)                                                                                       \
    __asm__ volatile("fninit; fldcw %[cw]; fld1; " code                                                  \
                     "; fnstsw %[sw]; fnstcw %[check]; fstpt %[value]; fninit"                           \
                     : [value] "=m"(result), [sw] "=m"(status), [check] "=m"(check)                      \
                     : [ptr] "r"(dest), [cw] "m"(cw)                                                     \
                     : "st", "memory")
            switch (op) {
            case 0: TEST("fstpt (%[ptr]); fldt (%[ptr])"); break;
            case 1: TEST("fbstp (%[ptr]); fbld (%[ptr])"); break;
            case 2: TEST(".byte 0x66; fnstenv (%[ptr]); .byte 0x66; fldenv (%[ptr])"); break;
            case 3: TEST("fnstenv (%[ptr]); fldenv (%[ptr])"); break;
            case 4: TEST(".byte 0x66; fnsave (%[ptr]); .byte 0x66; frstor (%[ptr])"); break;
            case 5: TEST("fnsave (%[ptr]); frstor (%[ptr])"); break;
            case 6: TEST("fxsave64 (%[ptr]); fninit; fxrstor64 (%[ptr])"); break;
            }
            unsigned bad = 0;
            for (int j = -16; j < (int)width + 16; j++)
                if ((j < 0 || j >= (int)width || (op == 6 && j >= 416)) && dest[j] != 0xa5)
                    bad++;
            if (status != 0x3800 || check != cw || memcmp(result, one, 10) || bad) {
                printf("ERROR %u %u %x %x %u\n", op, n, status, check, bad);
                return 1;
            }
            ++count;
        }
    }
    printf("PASS %u writable placements\n", count);
    return 0;
}
