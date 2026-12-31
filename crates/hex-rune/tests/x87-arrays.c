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

// Use the same load addresses and operands at each precision. A block of
// 131,072 terms also makes the integer reference sums exactly representable.
enum { COUNT = 131072 };
static double a[COUNT], b[COUNT];
static void initialise(void) {
    uint32_t seed = 0xdbab1357;
    for (unsigned i = 0; i < COUNT; ++i) {
        seed = seed * 1664525u + 1013904223u;
        a[i] = (1 + (seed & 1023)) * 0x1p-10;
        b[i] = (1 + (seed >> 22)) * 0x1p-10;
    }
}

// The loop carries a live x87 accumulator. The addresses are ordinary
// indexed array operands, independent of the guest stack pointer.
#define REDUCE(name, sequence, finish) \
__attribute__((noinline)) static double name(void) { \
    unsigned long long n = COUNT; \
    double result; \
    __asm__ volatile("fldz; 1: " sequence "; dec %[n]; jnz 1b; " finish "fstpl %[out]" \
        : [out] "=m"(result), [n] "+&r"(n) \
        : [a] "r"(a), [b] "r"(b) : "st", "st(1)", "memory", "cc"); \
    return result; \
}
REDUCE(sum, "faddl -8(%[a],%[n],8)", "")
REDUCE(dot, "fldl -8(%[a],%[n],8); fmull -8(%[b],%[n],8); faddp", "")
REDUCE(norm, "fldl -8(%[a],%[n],8); fmul %%st,%%st; faddp", "fsqrt; ")

static void sample(const char *name, double (*kernel)(void), uint16_t cw, int trial) {
    uint16_t status;
    double start = now();
    __asm__ volatile("fninit; fldcw %0" :: "m"(cw));
    double result = kernel();
    __asm__ volatile("fnstsw %0" : "=a"(status));
    double elapsed = now() - start;
    uint64_t bits;
    memcpy(&bits, &result, 8);
    printf("X87 %s trial=%d ms=%.4f result=%016llx sw=%04x\n",
           name, trial, elapsed, (unsigned long long)bits, status);
}

int main(void) {
    uint16_t saved;
    __asm__ volatile("fnstcw %0" : "=m"(saved));
    initialise();
    for (int t = 0; t < 6; ++t) {
        sample("sum53", sum, 0x027f, t);
        sample("dot53", dot, 0x027f, t);
        sample("normArray53", norm, 0x027f, t);
        sample("sum64", sum, 0x037f, t);
        sample("dot64", dot, 0x037f, t);
        sample("normArray64", norm, 0x037f, t);
    }
    __asm__ volatile("fninit; fldcw %0" :: "m"(saved));
    return ferror(stdout) != 0;
}
