// Exercise each physical tag bitmap at every TOP. Restore the host's
// original XMM and x87 registers before returning to compiled C.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint8_t buf[512]; } __attribute__((aligned(16))) Image;

static void sample(unsigned op, unsigned index, uint8_t *out) {
    Image save, input = {0}, result;
    unsigned top = (index >> 8) & 7;
    uint16_t cw = (index & 2048) ? 0x37c : 0x37f;
    uint16_t sw = (top << 11) | (index & 4096 ? 0x4700 : 0);
    memcpy(input.buf, &cw, 2);
    memcpy(input.buf + 2, &sw, 2);
    input.buf[4] = (uint8_t)index;
    input.buf[24] = 0x80;
    input.buf[25] = 0x1f;
    for (unsigned n = 0; n < 8; ++n) {
        uint64_t value = (UINT64_C(1) << 63) | ((uint64_t)((top + n) & 7) << 60);
        uint16_t exp = 0x3fff;
        if (n == 0 && op >= 16 && op < 20) {
            exp = op < 18 ? 0 : 0x7fff;
            value = op < 18 ? 1 : UINT64_C(0xc000000000000001);
        }
        memcpy(input.buf + 32 + n*16, &value, 8);
        memcpy(input.buf + 40 + n*16, &exp, 2);
    }
#define RUN(insn) __asm__ volatile( \
    "fxsave64 %0; fxrstor64 %2; xorl %%eax,%%eax; stc; " insn "; fxsave64 %1; fxrstor64 %0" \
    : "=&m"(save), "=m"(result) : "m"(input) : "eax", "cc", "memory")
    switch (op) {
        case 0: RUN("fld %%st(1)"); break;
        case 1: RUN("fxch %%st(1)"); break;
        case 2: RUN("fst %%st(1)"); break;
        case 3: RUN("fstp %%st(1)"); break;
        case 4: RUN("ffree %%st(1)"); break;
        case 5: RUN("ffreep %%st(1)"); break;
        case 6: RUN("fcmovb %%st(1),%%st"); break;
        case 7: RUN("fcmovnb %%st(1),%%st"); break;
        case 8: RUN("fadd %%st(1),%%st"); break;
        case 9: RUN("faddp"); break;
        case 10: RUN("fcom %%st(1)"); break;
        case 11: RUN("fcompp"); break;
        case 12: RUN("fxam"); break;
        case 13: RUN("fxtract"); break;
        case 14: RUN("fsincos"); break;
        case 15: RUN("fptan"); break;
        case 16: case 18: RUN("fcompp"); break;
        case 17: case 19: RUN("fucompp"); break;
        case 20: RUN("fcmove %%st(1),%%st"); break;
        case 21: RUN("fcmovne %%st(1),%%st"); break;
        case 22: RUN("fcmovu %%st(1),%%st"); break;
        case 23: RUN("fcmovnu %%st(1),%%st"); break;
        case 24: RUN("fcmovbe %%st(1),%%st"); break;
        case 25: RUN("fcmovnbe %%st(1),%%st"); break;
        case 26: RUN("fsin"); break;
        case 27: RUN("fcos"); break;
        case 28: RUN("fincstp"); break;
        case 29: RUN("fdecstp"); break;
        case 30: RUN("fabs"); break;
        case 31: RUN("fchs"); break;
        case 32: RUN("ftst"); break;
        default: RUN("fnop"); break;
    }
#undef RUN
    memcpy(out, result.buf, 5);
    for (unsigned j = 0; j < 8; ++j)
        memcpy(out + 5 + 10*j, result.buf + 32 + j*16, 10);
}

int main(void) {
    const char *hex = "0123456789abcdef";
    uint8_t row[85];
    char text[171];
    for (unsigned op = 0; op < 34; ++op) {
        for (unsigned i = 0; i < 8192; ++i) {
            sample(op, i, row);
            for (unsigned n = 0; n < sizeof(row); ++n) {
                text[2*n] = hex[row[n] >> 4];
                text[2*n+1] = hex[row[n] & 15];
            }
            text[170] = 0;
            printf("STACK %u %u %s\n", op, i, text);
        }
    }
    return ferror(stdout) != 0;
}
