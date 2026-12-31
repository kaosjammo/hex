// Check the x87 stack, carry, MXCSR and stored sum across a multiply and
// a scalar addition or subtraction. Begin each site with a finite hit,
// a zero, a finite miss and a NaN, before sweeping controls and inputs.
#include <stdint.h>
#include <stdio.h>

static void probe(unsigned op, unsigned n) {
    uint64_t one = (op & 2) == 0 ? 0x3f800000 : UINT64_C(0x3ff0000000000000);
    uint64_t sign = UINT64_C(1) << ((op & 2) == 0 ? 31 : 63);
    uint64_t normal = UINT64_C(1) << ((op & 2) == 0 ? 23 : 52);
    uint64_t inf = sign - normal;
    uint64_t qnan = sign | inf | (normal / 2) | 17, snan = inf | 7;
    uint64_t operands[][2] = {
        {one, one}, {0, one}, {sign, one}, {inf, 0}, {inf, one},
        {one + 1, one + 1}, {qnan, one}, {one, snan}, {qnan, snan},
        {one | sign, one}, {one, one - 1}, {normal, one},
    };
    uint64_t tails[] = {
        one, 0, 1, snan, qnan, inf, sign | inf, sign, sign | 1,
        normal, normal - 1, normal + 1, sign | one, one - 1, one + 1, inf - 1
    };
    unsigned mode = n / 192;
    uint64_t a = operands[n / 16 % 12][0], b = operands[n / 16 % 12][1];
    uint64_t c = tails[n % 16], value = 0;
    uint32_t mx = 0x1f84 | ((mode & 3) << 13) | ((mode & 4) << 4) | ((mode & 8) << 12);
    uint16_t cw = 0x7f | ((mode >> 4) << 8);
    uint32_t flags, reset = 0x1f80;
    uint16_t status, control;
    uint64_t top;
    unsigned char carry;
#define RUN(load, mul, combine, src, store) __asm__ volatile( \
    "fninit; fldcw %[cw]; fld1; fld1; faddp; ldmxcsr %[mx]; " \
    "movq %[b],%%xmm0; movq %[c],%%xmm2; stc; " \
    load "; " mul " %%xmm0,%%xmm1; " combine " " src ",%%xmm1; " \
    store " %%xmm1,%[value]; movaps %%xmm2,%%xmm1; setc %[carry]; " \
    "stmxcsr %[flags]; fnstsw %[status]; fnstcw %[control]; fstpl %[top]; " \
    "fninit; ldmxcsr %[reset]" \
    : [value] "+m"(value), [flags] "=m"(flags), [carry] "=m"(carry), \
      [status] "=m"(status), [control] "=m"(control), [top] "=m"(top) \
    : [a] "a"(a), [b] "m"(b), [c] "m"(c), [mx] "m"(mx), [cw] "m"(cw), [reset] "m"(reset) \
    : "memory", "cc", "st", "st(1)", "xmm0", "xmm1", "xmm2")
    switch (op) {
    case 0: RUN("movd %%eax,%%xmm1", "mulss", "addss", "%%xmm2", "movss"); break;
    case 1: RUN("movd %%eax,%%xmm1", "mulss", "subss", "%%xmm2", "movss"); break;
    case 2: RUN("movq %%rax,%%xmm1", "mulsd", "addsd", "%%xmm2", "movsd"); break;
    case 3: RUN("movq %%rax,%%xmm1", "mulsd", "subsd", "%%xmm2", "movsd"); break;
    case 4: RUN("movd %%eax,%%xmm1", "mulss", "addss", "%[c]", "movss"); break;
    case 5: RUN("movd %%eax,%%xmm1", "mulss", "subss", "%[c]", "movss"); break;
    case 6: RUN("movq %%rax,%%xmm1", "mulsd", "addsd", "%[c]", "movsd"); break;
    case 7: RUN("movq %%rax,%%xmm1", "mulsd", "subsd", "%[c]", "movsd"); break;
    }
#undef RUN
    printf("SUMS %u %u %016llx %04x %u %04x %04x %016llx\n", op, n,
           (unsigned long long)value, flags, carry, control, status, (unsigned long long)top);
}

int main(void) {
    // Visit every site before setting DAZ, which disables speculative
    // execution for the rest of the process.
    for (unsigned mode = 0; mode < 256; ++mode)
        for (unsigned op = 0; op < 8; ++op)
            for (unsigned i = 0; i < 192; ++i) probe(op, mode * 192 + i);
    return ferror(stdout);
}
