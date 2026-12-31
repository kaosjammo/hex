// Scalar consumers of MMX bit transfers. The first operand always occupies
// a physical MMX slot. Preserve carry, both XMM lanes and prior MXCSR flags.
#include <stdint.h>
#include <stdio.h>

static const uint32_t single[] = {
    0, 0x80000000, 1, 0x80000001, 0x7fffff, 0x807fffff, 0x800000, 0x80800000,
    0xffffff, 0x80ffffff, 0x1000000, 0x81000000, 0x3f800000, 0x7f7fffff,
    0x7f800000, 0x7f800001
};
static const uint64_t wide[] = {
    0, 1ULL<<63, 1, (1ULL<<63)+1, 0xfffffffffffff, 0x800fffffffffffff,
    0x10000000000000, 0x8010000000000000, 0x1fffffffffffff, 0x801fffffffffffff,
    0x20000000000000, 0x8020000000000000, 0x3ff0000000000000, 0x7fefffffffffffff,
    0x7ff0000000000000, 0x7ff0000000000001
};

static void probe(unsigned n) {
    unsigned a = n & 15, b = n >> 4 & 15, op = n >> 12 & 3;
    uint64_t x = op & 2 ? wide[a] : 0x1234567800000000ULL | single[a];
    uint64_t y = op & 2 ? wide[b] : single[b];
    if (n >= 16384) {
        // Cancellation between two normals can still produce an exact
        // subnormal many binades above the smallest normal. Straddle each
        // power of two and take adjacent values within the same binade.
        unsigned fraction = op & 2 ? 52 : 23;
        uint64_t sign = 1ULL << (op & 2 ? 63 : 31);
        uint64_t base = (1ULL + ((n & 255) >> 2)) << fraction;
        uint64_t low = n & 1 ? base + 1 : base - 1;
        uint64_t high = low + 1;
        x = (n & 2 ? high : low) ^ (n >= 32768 ? sign : 0);
        y = (n & 2 ? low : high) ^ (n >= 32768 ? sign : 0) ^ (op & 1 ? 0 : sign);
        if (!(op & 2)) x |= 0x1234567800000000ULL;
    }
    uint32_t mx = 0x1f84 | ((n >> 8 & 3) << 13) | ((n >> 10 & 1) << 6) | ((n >> 11 & 1) << 15);
    uint32_t flags, reset = 0x1f80;
    uint64_t value[2];
    unsigned char carry;
#define RUN(opcode) __asm__ volatile( \
    "fninit; ldmxcsr %[mx]; movq %[x],%%mm5; movq2dq %%mm5,%%xmm2; movq %[y],%%xmm3; " \
    "stc; " opcode "; setc %[carry]; movdqu %%xmm2,%[value]; stmxcsr %[flags]; emms; ldmxcsr %[reset]" \
    : [value] "=m"(value), [flags] "=m"(flags), [carry] "=qm"(carry) \
    : [x] "m"(x), [y] "m"(y), [mx] "m"(mx), [reset] "m"(reset) \
    : "memory", "cc", "mm5", "xmm2", "xmm3")
    switch (op) {
    case 0: RUN("addss %%xmm3,%%xmm2"); break;
    case 1: RUN("subss %%xmm3,%%xmm2"); break;
    case 2: RUN("addsd %%xmm3,%%xmm2"); break;
    default: RUN("subsd %%xmm3,%%xmm2"); break;
    }
#undef RUN
    printf("TINY %u %016llx%016llx %04x %u\n", n, (unsigned long long)value[1],
           (unsigned long long)value[0], flags, carry);
}

int main(void) {
    for (unsigned i = 0; i < 49152; ++i) probe(i);
    return ferror(stdout);
}
