// Native x86-64 experiment. Compare an integer rule for masked scalar
// conversions of |x| < 1 with both SSE2 and AVX instructions.
#include <stdint.h>
#include <stdio.h>

#define CONVERT(op, dst) do {                                               \
    __asm__ volatile("ldmxcsr %2; " op " %3,%0; stmxcsr %1; ldmxcsr %4"    \
                     : "=r"(dst), "=m"(status)                              \
                     : "m"(control), "m"(bits), "m"(saved) : "memory");     \
} while (0)
#define SELECT(op, dst, vex) do {                                           \
    if (vex) CONVERT("v" op, dst); else CONVERT(op, dst);                    \
} while (0)
#define RUN(dst) do {                                                       \
    if (wide) {                                                             \
        if (truncate) SELECT("cvttsd2si", dst, vex);                         \
        else SELECT("cvtsd2si", dst, vex);                                  \
    } else {                                                                \
        if (truncate) SELECT("cvttss2si", dst, vex);                         \
        else SELECT("cvtss2si", dst, vex);                                  \
    }                                                                       \
} while (0)

static int test(uint64_t bits, int wide, int dest64, int truncate,
                int vex, uint32_t control) {
    const int sign = wide ? 63 : 31;
    const int frac = wide ? 52 : 23;
    const unsigned bias = wide ? 1023 : 127;
    const uint64_t one = (uint64_t)bias << frac;
    const uint64_t half = (uint64_t)(bias - 1) << frac;
    const uint64_t mag = bits & ((UINT64_C(1) << sign) - 1);
    const int negative = (bits >> sign) & 1;
    if (mag >= one || (control & 0x1f80) != 0x1f80)
        return 0;
    const int nonzero = mag && !((control & 64) && (mag >> frac) == 0);
    const unsigned rc = truncate ? 3 : (control >> 13) & 3;
    const int away = rc == 0 ? mag > half : rc == 1 ? negative : rc == 2 && !negative;
    const int want = nonzero && away ? (negative ? -1 : 1) : 0;
    const uint32_t expected = control | (nonzero ? 32 : 0);
    uint32_t saved, status;
    int64_t result;
    __asm__ volatile("stmxcsr %0" : "=m"(saved));
    if (dest64) {
        RUN(result);
    } else {
        int32_t narrow;
        RUN(narrow);
        result = narrow;
    }
    return result == want && status == expected ? 1 : -1;
}

int main(void) {
    uint64_t seed = UINT64_C(0x93e3248da91beb0f);
    unsigned failures = 0;
    puts("encoding,source_bits,destination_bits,truncate,accepted,rejected,mismatches");
    for (int vex = 0; vex <= 1; ++vex)
    for (int wide = 0; wide <= 1; ++wide)
    for (int dest64 = 0; dest64 <= 1; ++dest64)
    for (int truncate = 0; truncate <= 1; ++truncate) {
        const int frac = wide ? 52 : 23;
        const uint64_t normal = UINT64_C(1) << frac;
        const uint64_t one = (wide ? 1023 : 127) * normal;
        const uint64_t half = one - normal;
        const uint64_t edge[] = {0, 1, normal-1, normal, normal+1, half-1, half,
                                 half+1, one-1, one, one+1, one*2+normal, one*2+normal+1};
        unsigned accepted = 0, rejected = 0, wrong = 0;
        for (unsigned env = 0; env < 32; ++env)
        for (int negative = 0; negative <= 1; ++negative)
        for (unsigned k = 0; k < 1024; ++k) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            uint64_t mag = k < sizeof edge / sizeof edge[0] ? edge[k] : seed % one;
            uint64_t bits = mag | (uint64_t)negative << (wide ? 63 : 31);
            // Vary RC, FTZ, DAZ and pre-existing sticky flags independently.
            uint32_t control = 0x1f80 | ((env & 7) << 13) | ((env & 8) << 3)
                               | (env & 16 ? seed & 63 : 0);
            int match = test(bits, wide, dest64, truncate, vex, control);
            accepted += match != 0;
            rejected += match == 0;
            wrong += match < 0;
        }
        printf("%s,%d,%d,%d,%u,%u,%u\n", vex ? "AVX" : "SSE2",
               wide ? 64 : 32, dest64 ? 64 : 32, truncate, accepted, rejected, wrong);
        failures += wrong;
    }
    return failures != 0 || ferror(stdout);
}
