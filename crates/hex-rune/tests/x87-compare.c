// Load both physical slots without arithmetic. Compare the register and
// memory forms with independently masked invalid and denormal exceptions.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint8_t buf[512]; } __attribute__((aligned(16))) Image;
#define J (UINT64_C(1) << 63)
static void sample(unsigned op, unsigned i, uint8_t *out) {
    unsigned x = i & 31, y = (i >> 5) & 31;
    unsigned top = (x + 3*y + (i >> 12)) & 7;
    Image saved, input = {0}, result;
    uint16_t cw = 0x37c | ((i >> 10) & 3);
    uint16_t sw = (top << 11) | 4 | (i & 4096 ? 0x4700 : 0);
    memcpy(input.buf, &cw, 2);
    memcpy(input.buf+2, &sw, 2);
    input.buf[4] = 0xff;
    input.buf[24] = 0x80;
    input.buf[25] = 0x1f;
    const uint64_t sig[] = {0, 1, J-1, J, J, J, J+1, J, J, J, J+7, J+(J>>1)+11, 0, J-1, J, J+1};
    const uint16_t exp[] = {0, 0, 0, 0, 1, 0x3fff, 0x3fff, 0x4000, 0x7ffe, 0x7fff, 0x7fff,
                            0x7fff, 0x7fff, 0x3fff, 0x3ffe, 0};
    for (unsigned n = 0; n < 8; ++n) {
        unsigned k = n == 0 ? x : n == 1 ? y : 5;
        unsigned slot = (top+n) & 7;
        uint16_t e = exp[k & 15] | ((k & 16) << 11);
        if ((k & 15) == 15) input.buf[4] &= ~(1 << slot);
        memcpy(input.buf+32+16*n, &sig[k & 15], 8);
        memcpy(input.buf+40+16*n, &e, 2);
    }
    unsigned wide = op == 13 || op == 14;
    uint64_t one = wide ? UINT64_C(0x3ff0000000000000) : 0x3f800000;
    uint64_t tiny = UINT64_C(1) << (wide ? 52 : 23);
    uint64_t inf = 2*one + tiny;
    uint64_t bits[] = {0,1,tiny-1,tiny,tiny+1,one,one+1,one+tiny,inf-1,inf,inf+7,
                       inf+tiny/2+11,one-1,one-tiny,2,3};
    uint64_t mem = bits[y & 15] | (y & 16 ? (wide ? J : J>>32) : 0);
    if (op >= 15) mem = ((uint64_t)y*0x1234685b) ^ ((uint64_t)(y & 1)<<31);
    uint16_t flags;
#define RUN(insn) __asm__ volatile( \
    "fxsave64 %0; fxrstor64 %3; movl $0x7fffffff, %%eax; addl $1, %%eax; stc; " \
    insn "; seto %%al; lahf; fxsave64 %1; fxrstor64 %0" \
    : "=&m"(saved), "=m"(result), "=&a"(flags) : "m"(input), "m"(mem) : "cc", "memory")
    switch (op) {
        case 0: RUN("fcom %%st(1)"); break;
        case 1: RUN("fcomp %%st(1)"); break;
        case 2: RUN("fcompp"); break;
        case 3: RUN("fucom %%st(1)"); break;
        case 4: RUN("fucomp %%st(1)"); break;
        case 5: RUN("fucompp"); break;
        case 6: RUN("fcomi %%st(1)"); break;
        case 7: RUN("fcomip %%st(1)"); break;
        case 8: RUN("fucomi %%st(1)"); break;
        case 9: RUN("fucomip %%st(1)"); break;
        case 10: RUN("ftst"); break;
        case 11: RUN("fcoms %4"); break;
        case 12: RUN("fcomps %4"); break;
        case 13: RUN("fcoml %4"); break;
        case 14: RUN("fcompl %4"); break;
        case 15: RUN("ficoms %4"); break;
        case 16: RUN("ficomps %4"); break;
        case 17: RUN("ficoml %4"); break;
        default: RUN("ficompl %4"); break;
    }
#undef RUN
    memcpy(out,result.buf,5);
    memcpy(out+5,&flags,2);
    unsigned after = result.buf[3] >> 3 & 7;
    for (unsigned n = 0; n < 2; ++n)
        memcpy(out+7+10*n,result.buf+32+16*((top+n-after)&7),10);
}

int main(void) {
    const char *digits = "0123456789abcdef";
    for (unsigned op = 0; op < 19; ++op)
        for (unsigned base = 0; base < 8192; base += 16) {
            unsigned char block[27*16];
            char text[2*sizeof block+1];
            for (unsigned j = 0; j < 16; ++j) sample(op,base+j,block+27*j);
            for (unsigned j = 0; j < sizeof block; ++j) {
                text[2*j] = digits[block[j]>>4];
                text[2*j+1] = digits[block[j]&15];
            }
            text[sizeof text-1] = 0;
            printf("COMPARE %u %u %s\n",op,base,text);
        }
    return ferror(stdout);
}
