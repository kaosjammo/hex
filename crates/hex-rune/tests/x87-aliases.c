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

// Compare with the previous binary80 build, which implemented the same
// transfers but recomputed every tag on every move. No packed arithmetic
// is needed by either benchmark binary.
enum { COUNT = 131072 };
static uint64_t data[COUNT];

#define KERNEL(name, body) \
static __attribute__((noinline)) uint64_t name(void) { \
    uint64_t n = COUNT, value; \
    __asm__ volatile("movq %[src], %%mm7; 1: " body "; dec %[n]; jnz 1b; movq %%mm7, %[v]; emms" \
         : [n] "+&r"(n), [v] "=r"(value) : [src] "m"(data[0]), [a] "r"(data) \
         : "mm6", "mm7", "xmm1", "memory", "cc"); \
    return value; \
}
KERNEL(stream, "movq -8(%[a],%[n],8),%%mm6; movq %%mm6,%%mm7")
KERNEL(readback, "movq2dq %%mm7,%%xmm1; movdq2q %%xmm1,%%mm7")
KERNEL(reset, "emms; movq -8(%[a],%[n],8),%%mm7")

static void sample(const char *name, uint64_t (*kernel)(void), unsigned trial) {
    uint16_t sw;
    __asm__ volatile("fninit; fld1; fxam" ::: "st", "memory");
    double start = now();
    uint64_t result = kernel();
    double elapsed = now() - start;
    __asm__ volatile("fnstsw %0" : "=a"(sw));
    printf("X87 %s trial=%u ms=%.4f result=%016llx sw=%04x\n",
           name, trial, elapsed, (unsigned long long)result, sw);
}

int main(void) {
    for (unsigned i = 0; i < COUNT; ++i) data[i] = (i + 1) * UINT64_C(0xa682a4624ab3cbef);
    for (unsigned i = 0; i < 6; ++i) {
        sample("mmxStream", stream, i);
        sample("mmxRead", readback, i);
        sample("mmxReset", reset, i);
    }
    return ferror(stdout) != 0;
}
