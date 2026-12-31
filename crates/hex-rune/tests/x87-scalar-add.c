// Build the same kernels on Linux x86-64 for reference bits and Win64 for HEX.
#include <stdint.h>
#include <stdio.h>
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

// Ordinary inputs never need the denormal fallback. Keep a true dependency
// between iterations and check the final bits including the untouched lanes.
static void probe(int wide, int sub, int trial) {
    static const char *names[] = {"addSingle", "subSingle", "addDouble", "subDouble"};
    uint64_t step = wide ? 0x3fd0000000000000ULL : 0x3e800000;
    uint64_t seed = wide ? 0x40f0000000000000ULL : 0x4040000047800000ULL;
    uint64_t result, left = 131072;
    unsigned flags, old, initial = 0x1f80;
    double start = now();
#define RUN(op) __asm__ volatile( \
    "stmxcsr %[old]; ldmxcsr %[initial]; movq %[x],%%xmm2; movq %[step],%%xmm3; 1: " op " %%xmm3,%%xmm2; dec %[n]; jnz 1b; " \
    "movq %%xmm2,%[value]; stmxcsr %[flags]; ldmxcsr %[old]" \
    : [old] "=&m"(old), [value] "=r"(result), [n] "+&r"(left), [flags] "=m"(flags) \
    : [initial] "m"(initial), [x] "m"(seed), [step] "m"(step) : "xmm2", "xmm3", "cc", "memory")
    switch (2*wide + sub) {
    case 0: RUN("addss"); break;
    case 1: RUN("subss"); break;
    case 2: RUN("addsd"); break;
    default: RUN("subsd"); break;
    }
#undef RUN
    double elapsed = now() - start;
    printf("X87 %s trial=%d ms=%.4f result=%016llx sw=%04x\n",
           names[2*wide + sub], trial, elapsed, (unsigned long long)result, flags);
}
int main(void) {
    for (int t = 0; t < 6; ++t)
        for (int i = 0; i < 4; ++i) probe(i >> 1, i & 1, t);
    return ferror(stdout);
}
