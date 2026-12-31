// Build the same kernels on Linux x86-64 for reference bits and Win64 for HEX.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
static double now(void) {
    LARGE_INTEGER t, f;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return 1000.0 * t.QuadPart / f.QuadPart;
}
#else
#include <time.h>
static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec * 1e-6;
}
#endif

// The two runs use the same DLL and data. Clearing the invalid mask
// forces the checked path for float-to-integer conversions. The round
// trip also clears the precision mask. All its operands are exact.
enum { COUNT = 65536 };
static uint64_t singles[COUNT];
static uint64_t doubles[2 * COUNT] __attribute__((aligned(16)));

#define KERNEL(name, body, data) \
static __attribute__((noinline)) uint64_t name(void) { \
    uint64_t n = COUNT, value = 0xfffffff900000017ULL; \
    const uint64_t *p = data; \
    __asm__ volatile("movq %[v],%%mm7; 1: " body "; dec %[n]; jnz 1b; movq %%mm7,%[v]; emms" \
        : [n] "+&r"(n), [p] "+&r"(p), [v] "+r"(value) : \
        : "mm6", "mm7", "xmm2", "memory", "cc"); \
    return value; \
}
KERNEL(round_trip, "cvtpi2ps %%mm7,%%xmm2; cvtps2pi %%xmm2,%%mm7", singles)
KERNEL(sum_single, "cvtps2pi (%[p]),%%mm6; paddd %%mm6,%%mm7; add $8,%[p]", singles)
KERNEL(sum_double, "cvtpd2pi (%[p]),%%mm6; paddd %%mm6,%%mm7; add $16,%[p]", doubles)
KERNEL(trunc_single, "cvttps2pi (%[p]),%%mm6; paddd %%mm6,%%mm7; add $8,%[p]", singles)
KERNEL(trunc_double, "cvttpd2pi (%[p]),%%mm6; paddd %%mm6,%%mm7; add $16,%[p]", doubles)

static void sample(const char *name, uint64_t (*kernel)(void), unsigned trial, int helper) {
    uint16_t sw;
    uint32_t mx = helper ? (kernel == round_trip ? 0xf00 : 0x1f00) : 0x1f80;
    uint32_t got, old;
    double start = now();
    __asm__ volatile("fninit; stmxcsr %0; ldmxcsr %1" : "=m"(old) : "m"(mx) : "memory");
    uint64_t result = kernel();
    __asm__ volatile("fnstsw %0; stmxcsr %1; ldmxcsr %2" : "=a"(sw), "=m"(got) : "m"(old) : "memory");
    double elapsed = now() - start;
    if (got != (mx | (kernel == round_trip ? 0 : 32))) {
        fprintf(stderr, "Unexpected MXCSR %x in %s\n", got, name);
        exit(2);
    }
    printf("X87 %s trial=%u ms=%.4f result=%016llx sw=%04x\n",
           name, trial, elapsed, (unsigned long long)result, sw);
}

int main(int argc, char **argv) {
    int helper = argc == 2 && !strcmp(argv[1], "helper");
    if (argc != 1 + helper) return 1;
    printf("MODE %s\n", helper ? "helper" : "hardware");
    for (unsigned i = 0; i < COUNT; ++i) {
        float pair[] = { (float)(i % 137) + 0.75f, -(float)(i % 173) - 0.5f };
        double wide[] = { pair[0], pair[1] };
        memcpy(singles + i, pair, 8);
        memcpy(doubles + 2*i, wide, 16);
    }
    for (unsigned i = 0; i < 6; ++i) {
        sample("roundTrip", round_trip, i, helper);
        sample("sumSingle", sum_single, i, helper);
        sample("sumDouble", sum_double, i, helper);
        sample("truncSingle", trunc_single, i, helper);
        sample("truncDouble", trunc_double, i, helper);
    }
    return ferror(stdout);
}
