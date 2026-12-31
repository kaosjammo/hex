// Capture arithmetic flags and pending x87 state before a waiting operation.
// In particular, distinguish an exact tiny store from a suppressed write.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define J (UINT64_C(1) << 63)
typedef struct { uint64_t m, e; } Ext;
typedef struct { uint8_t buf[512]; } __attribute__((aligned(16))) Image;
static const Ext inputs[] = {
    {1, 0x8000}, {J+3, 0x8000}, {J, 16383-149}, {J, 16383-1074},
    {J, 16383-127}, {J, 16383-1023}, {J+1, 16383-149}, {J+1, 16383-1074},
    {J|J/2|7, 32767}, {J|J/2|7, 65535}, {J+5, 32767}, {J, 0xffff},
    {1, 0}, {J+1, 0}, {J, 16383}, {UINT64_MAX, 32766}
};

static void sample(unsigned op, unsigned index, uint8_t *row) {
    const Ext *x = &inputs[index % 16];
    unsigned mode = index/16;
    uint16_t cw = 0x40 | (mode & 63) | ((mode >> 6 & 3) << 10)
        | ((const unsigned[]){0,2,3})[mode >> 8] << 8;
    uint64_t out = UINT64_C(0x5a5a5a5a5a5a5a5a);
    // Both memory encodings are signalling NaNs, with non-trivial payloads.
    const uint64_t mem = UINT64_C(0x7ff000017f800007);
    Image image;
    uint16_t flags;
#define RUN(insn) __asm__ volatile( \
    "fninit; fldcw %[cw]; fld1; fldt %[x]; movl $0x7fffffff, %%eax; addl $1, %%eax; " \
    insn "; seto %%al; lahf; fxsave64 %[image]; fninit" \
    : [image] "=m"(image), [out] "+m"(out), "=a"(flags) \
    : [cw] "m"(cw), [x] "m"(*x), [mem] "m"(mem) : "cc", "memory", "st", "st(1)")
    switch (op) {
        case 0: RUN("fsqrt"); break;
        case 1: RUN("fstps %[out]"); break;
        case 2: RUN("fstpl %[out]"); break;
        case 3: RUN("fsts %[out]"); break;
        case 4: RUN("fstl %[out]"); break;
        case 5: RUN("fadds %[mem]"); break;
        case 6: RUN("faddl %[mem]"); break;
        case 7: RUN("fsubrs %[mem]"); break;
        case 8: RUN("fsubrl %[mem]"); break;
        case 9: RUN("fmuls %[mem]"); break;
        case 10: RUN("fmull %[mem]"); break;
        case 11: RUN("fdivs %[mem]"); break;
        case 12: RUN("fdivl %[mem]"); break;
        case 13: RUN("fcomi %%st(1)"); break;
        case 14: RUN("fucomi %%st(1)"); break;
        case 15: RUN("fcomip %%st(1)"); break;
        case 16: RUN("fucomip %%st(1)"); break;
        case 17: RUN("faddp"); break;
        case 18: RUN("fmulp"); break;
        default: RUN("fdivp"); break;
    }
#undef RUN
    memcpy(row, image.buf, 5);
    // Physical registers 6 and 7, including the popped slot.
    unsigned top = (image.buf[3] >> 3) & 7;
    for (unsigned j = 6; j < 8; ++j)
        memcpy(row + 5 + (j-6)*10, image.buf + 32 + ((j-top)&7)*16, 10);
    memcpy(row+25, &out, 8);
    memcpy(row+33, &flags, 2);
}

int main(void) {
    const char *digits = "0123456789abcdef";
    uint8_t block[16*35];
    char text[sizeof(block)*2+1];
    for (unsigned op=0; op<20; ++op) {
        for (unsigned base=0; base<12288; base+=16) {
            for (unsigned j=0; j<16; ++j) sample(op, base+j, block+j*35);
            for (unsigned i=0; i<sizeof(block); ++i) {
                text[i*2] = digits[block[i] >> 4];
                text[i*2+1] = digits[block[i] & 15];
            }
            text[sizeof(block)*2] = 0;
            printf("EXCEPTIONS %u %u %s\n", op, base, text);
        }
    }
    return ferror(stdout) != 0;
}
