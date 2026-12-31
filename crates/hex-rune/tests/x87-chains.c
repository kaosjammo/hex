// Adjacent scalar operations with live upper lanes, x87 stack and carry.
// A single probe site sees all rounding, DAZ and FTZ combinations.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t operand(unsigned i, unsigned wide) {
    unsigned fraction = wide ? 52 : 23;
    uint64_t q = UINT64_C(1) << (wide ? 61 : 29);
    uint64_t ulp = UINT64_C(1) << fraction;
    uint64_t one = 2*q - ulp;
    uint64_t inf = 4*q - ulp;
    uint64_t values[] = {
        0, 1, ulp-1, ulp, q-1, q, q+1, one-1, one, one+1, 3*q-1, 3*q,
        inf-1, inf, inf+13, inf + ulp/2 + 9
    };
    return values[i & 15] | (i & 16 ? 4*q : 0);
}

static void probe(unsigned form, unsigned op, unsigned mode, unsigned index, unsigned char *out) {
    unsigned wide = op >> 2;
    unsigned x = index & 31, y = index >> 5;
    unsigned z = (x + 13*y) & 31;
    // Include exact cancellation in the first operation and distinguish
    // rounding after the first addition from a reassociated expression.
    if (y == 0) y = x ^ (op & 2 ? 0 : 16);
    uint64_t a[] = {operand(x, wide), UINT64_C(0xfedcba9876543210)};
    if (!wide) a[0] |= UINT64_C(0xa5fedcba00000000);
    uint64_t b = operand(y, wide), c = operand(z, wide);
    uint32_t mx = 0x1f84 | ((mode & 3) << 13) | ((mode & 4) << 4) | ((mode & 8) << 12);
    uint32_t flags, reset = 0x1f80;
    uint16_t status;
    uint64_t top, result[2];
    unsigned char carry;
#define RUN(load, first, r1, second, r2) __asm__ volatile( \
    "fninit; fld1; fld1; faddp; ldmxcsr %[mx]; movq %[b],%%xmm2; movq %[c],%%xmm3; " \
    "stc; " load "; " first " " r1 ",%%xmm1; " second " " r2 ",%%xmm1; " \
    "movdqu %%xmm1,%[result]; setc %[carry]; stmxcsr %[flags]; fnstsw %[status]; " \
    "fstpl %[top]; fninit; ldmxcsr %[reset]" \
    : [result] "=m"(result), [carry] "=qm"(carry), [flags] "=m"(flags), \
      [status] "=m"(status), [top] "=m"(top) \
    : [a] "m"(a), [b] "m"(b), [c] "m"(c), [mx] "m"(mx), [reset] "m"(reset) \
    : "cc", "memory", "st", "st(1)", "xmm1", "xmm2", "xmm3")
#define FORMS(i, op1, op2, narrow, square) \
    case i: RUN("movdqu %[a],%%xmm1",op1,"%%xmm2",op2,"%%xmm3"); break; \
    case i+8: RUN(narrow " %[a],%%xmm1",op1,"%%xmm2",op2,"%%xmm3"); break; \
    case i+16: RUN("movdqu %[a],%%xmm1",op1,"%%xmm1",op2,"%%xmm3"); break; \
    case i+24: RUN("movdqu %[a],%%xmm1",op1,"%%xmm2",op2,"%%xmm1"); break; \
    case i+32: RUN("movdqu %[a],%%xmm1; " square " %%xmm1,%%xmm1",op1,"%%xmm2",op2,"%%xmm3"); break; \
    case i+40: RUN("movdqu %[a],%%xmm1; " square " %%xmm1,%%xmm1",op1,"%%xmm1",op2,"%%xmm3"); break; \
    case i+48: RUN(narrow " %[a],%%xmm1; " square " %%xmm1,%%xmm1",op1,"%%xmm2",op2,"%%xmm3"); break; \
    case i+56: RUN("movdqu %[a],%%xmm1; " square " %%xmm1,%%xmm1",op1,"%%xmm2",op2,"%%xmm1"); break
    switch (op+form*8) {
    FORMS(0,"addss","addss","movd","mulss");
    FORMS(1,"addss","subss","movd","mulss");
    FORMS(2,"subss","addss","movd","mulss");
    FORMS(3,"subss","subss","movd","mulss");
    FORMS(4,"addsd","addsd","movq","mulsd");
    FORMS(5,"addsd","subsd","movq","mulsd");
    FORMS(6,"subsd","addsd","movq","mulsd");
    FORMS(7,"subsd","subsd","movq","mulsd");
    default: return;
    }
#undef FORMS
#undef RUN
    memcpy(out, result, 16);
    memcpy(out+16, &flags, 4);
    memcpy(out+20, &status, 2);
    out[22] = carry;
    memcpy(out+23, &top, 8);
}

int main(void) {
    const char digits[] = "0123456789abcdef";
    for (unsigned mode = 0; mode < 16; ++mode)
        for (unsigned form = 0; form < 8; ++form)
            for (unsigned op = 0; op < 8; ++op)
                for (unsigned base = 0; base < 1024; base += 16) {
                    unsigned char block[31*16];
                    char hex[2*sizeof block + 1];
                    for (unsigned i = 0; i < 16; ++i)
                        probe(form,op,mode,base+i,block+31*i);
                    for (unsigned j = 0; j < sizeof block; ++j) {
                        hex[2*j] = digits[block[j] >> 4];
                        hex[2*j+1] = digits[block[j] & 15];
                    }
                    hex[sizeof hex-1] = 0;
                    printf("CHAINS %u %u %u %u %s\n",mode,form,op,base,hex);
                }
    return ferror(stdout);
}
