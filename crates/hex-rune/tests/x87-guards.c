// Compare the complete observable results on native x86-64 and RUNE v2.
// Include both sides of each guard, both NaN orders and both signs of zero.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t operand(unsigned i, int wide) {
    unsigned f = wide ? 52 : 23;
    uint64_t quarter = 1ULL << (wide ? 61 : 29);
    uint64_t inf = 4 * quarter - (1ULL << f);
    uint64_t values[] = {
        0, 1, (1ULL << f) - 1, 1ULL << f, quarter - 1, quarter,
        quarter + 1, 2 * quarter - 1, 2 * quarter, 3 * quarter - 1,
        3 * quarter, inf - 1, inf, inf + 1, inf + (1ULL << (f-1)) + 3,
        inf + (1ULL << (f-1)) + 7
    };
    return values[i & 15] | (i & 16 ? 4 * quarter : 0);
}

static void scalar(unsigned n) {
    unsigned op = (n >> 14) & 3, form = n >> 16;
    uint64_t x[2] = {operand(n & 31, op & 2), 0xeeddccbbaa998877ULL};
    if (!(op & 2)) x[0] |= 0xdecafbad00000000ULL;
    uint64_t y = operand(n >> 5 & 31, op & 2);
    uint32_t mx = 0x1f84 | ((n >> 10 & 3) << 13) | ((n >> 12 & 1) << 6) | ((n >> 13 & 1) << 15);
    uint32_t flags, reset = 0x1f80;
    uint64_t value[2];
    unsigned char carry;
#define RUN(body, dst) __asm__ volatile( \
    "ldmxcsr %[mx]; movdqu %[x],%%xmm2; movq %[y],%%xmm3; stc; " body "; setc %[carry]; " \
    "movdqu " dst ",%[value]; stmxcsr %[flags]; ldmxcsr %[reset]" \
    : [value] "=m"(value), [flags] "=m"(flags), [carry] "=qm"(carry) \
    : [x] "m"(x), [y] "m"(y), [mx] "m"(mx), [reset] "m"(reset) \
    : "memory", "cc", "xmm2", "xmm3", "xmm14", "xmm15")
#define CASES(num, instr) \
    case num: RUN(instr " %%xmm3,%%xmm2", "%%xmm2"); break; \
    case num+4: RUN(instr " %[y],%%xmm2", "%%xmm2"); break; \
    case num+8: RUN("movapd %%xmm2,%%xmm14; " instr " %%xmm14,%%xmm14", "%%xmm14"); break; \
    case num+12: RUN("movq %%xmm2,%%xmm15; movapd %%xmm15,%%xmm14; " instr " %%xmm3,%%xmm14", "%%xmm14"); break
    switch (op + form * 4) {
        CASES(0, "addss");
        CASES(1, "subss");
        CASES(2, "addsd");
        CASES(3, "subsd");
    }
#undef CASES
#undef RUN
    printf("GUARDS %u %016llx%016llx %04x %u\n", n, (unsigned long long)value[1],
           (unsigned long long)value[0], flags, carry);
}

static uint64_t term(unsigned i) {
    static const unsigned exp[] = {1007, 1008, 1023, 1024, 1039, 1040, 0, 2047};
    return ((uint64_t)exp[i & 7] << 52) | (i & 8 ? 1ULL << 32 : 0);
}

static void snapshot(unsigned char *result, const unsigned char *image, uint64_t z) {
    memcpy(result, image, 5);
    memcpy(result+5, image+32+6*16, 10);
    memcpy(result+15, image+32+7*16, 10);
    memcpy(result+25, &z, 8);
}

static void record(unsigned index, const unsigned char *result, unsigned size) {
    char hex[215];
    for (unsigned i = 0; i < size; ++i) {
        const char *digits = "0123456789abcdef";
        hex[2*i] = digits[result[i] >> 4];
        hex[2*i+1] = digits[result[i] & 15];
    }
    hex[2*size] = 0;
    printf("GUARDS %u %s\n", index, hex);
}

static __attribute__((noinline)) void square(unsigned n) {
    static const unsigned pc[] = {0, 2, 3};
    unsigned short cw = 0x7f | (pc[n / 256 % 3] << 8) | (n / 768 % 4 << 10);
    uint64_t x = term(n), y = term(n >> 4), z;
    static _Alignas(16) unsigned char image[512];
#define SQUARE(op) __asm__ volatile("fninit; fldcw %[cw]; fldl %[x]; fldl %[y]; " op "; " \
    "fld %%st(0); fmulp; fsqrt; fstpl %[z]; fxsave64 %[image]; fninit" \
    : [image] "=m"(image), [z] "=m"(z) : [cw] "m"(cw), [x] "m"(x), [y] "m"(y) \
    : "st", "st(1)", "memory")
    if (n < 3072) SQUARE("faddp");
    else SQUARE("fmulp");
#undef SQUARE
    unsigned char result[33];
    snapshot(result, image, z);
    record(262144+n, result, sizeof result);
}

// Switch precision while carrying the result through a scalar SSE update.
// Snapshot both stages, including the stale register bits after the pops.
// Each stage reloads the guest stack slot that the preceding store wrote.
static __attribute__((noinline)) void mixed(unsigned n) {
    static const unsigned pc[] = {0, 2, 3};
    unsigned mode = (n >> 8) % 12, mxmode = n / 3072;
    unsigned short first = 0x7f | (pc[mode % 3] << 8) | (mode / 3 << 10);
    unsigned short second = 0x7f | (pc[(mode+1) % 3] << 8) | ((3 - mode / 3) << 10);
    // Retain the original sweep, then run all sixteen ordered pairs
    // of precision controls on identical operands, including PC=01.
    unsigned step_index = n;
    if (n >= 49152) {
        unsigned k = n - 49152;
        mxmode = k >> 14;
        first = 0x7f | ((k >> 8 & 3) << 8) | ((k >> 12 & 3) << 10);
        second = 0x7f | ((k >> 10 & 3) << 8) | ((3 - (k >> 12 & 3)) << 10);
        step_index = (k & 255) | ((k >> 12) << 8);
    }
    uint32_t mx = 0x1f84 | ((mxmode & 3) << 13) | ((mxmode & 4) << 4) | ((mxmode & 8) << 12);
    uint32_t reset = 0x1f80;
    uint64_t x = term(n), y = term(n >> 4), z, w, updated;
    uint64_t step = operand((step_index ^ (step_index >> 6)) & 31, 1);
    static _Alignas(16) unsigned char before[512], after[512];
    unsigned char carry;
    __asm__ volatile(
        "fninit; ldmxcsr %[mx]; stc; fldcw %[first]; "
        "fldl %[x]; fldl %[y]; faddp; fld %%st(0); fmulp; fsqrt; fstpl %[z]; "
        "movsd %[z],%%xmm2; movapd %%xmm2,%%xmm3; addsd %[step],%%xmm3; "
        "movsd %%xmm3,%[updated]; fxsave64 %[before]; fldcw %[second]; "
        "fldl %[updated]; fldl %[y]; faddp; fld %%st(0); fmulp; fsqrt; fstpl %[w]; "
        "movsd %[w],%%xmm2; subsd %[step],%%xmm2; fxsave64 %[after]; "
        "setc %[carry]; fninit; ldmxcsr %[reset]"
        : [before] "=m"(before), [after] "=m"(after), [z] "=&m"(z), [w] "=&m"(w),
          [updated] "=&m"(updated), [carry] "=qm"(carry)
        : [x] "m"(x), [y] "m"(y), [step] "m"(step), [mx] "m"(mx), [reset] "m"(reset),
          [first] "m"(first), [second] "m"(second)
        : "st", "st(1)", "xmm2", "xmm3", "memory", "cc");
    unsigned char result[107];
    for (unsigned i = 0; i < 2; ++i) {
        unsigned char *p = result + 53*i;
        const unsigned char *image = i ? after : before;
        snapshot(p, image, i ? w : z);
        memcpy(p+33, image+24, 4);
        memcpy(p+37, image+160+(i ? 2 : 3)*16, 16);
    }
    result[106] = carry;
    record(268288+n, result, sizeof result);
}

int main(void) {
    for (unsigned n = 0; n < 262144; ++n) scalar(n);
    for (unsigned n = 0; n < 6144; ++n) square(n);
    for (unsigned n = 0; n < 49152 + 262144; ++n) mixed(n);
    return ferror(stdout);
}
