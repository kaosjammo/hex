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

#define KERNEL(name, suffix) \
__attribute__((noinline)) static double name(double value, double step) { \
    for (int i = 0; i < 100000; ++i) { \
        double out; \
        __asm__ volatile("fldl %1; fldl %2; faddp; " suffix "fstpl %0" \
                         : "=m"(out) : "m"(value), "m"(step) : "st", "st(1)"); \
        value = out; \
    } \
    return value; \
}
KERNEL(add, "")
KERNEL(norm, "fld %%st(0); fmulp; fsqrt; ")

static void sample(const char *name, double (*kernel)(double,double),
                   uint16_t cw, double step, int trial) {
    double start = now();
    uint16_t sw;
    __asm__ volatile("fninit; fldcw %0" :: "m"(cw));
    double result = kernel(1.25, step);
    __asm__ volatile("fnstsw %0" : "=a"(sw));
    double elapsed = now() - start;
    uint64_t bits;
    memcpy(&bits, &result, 8);
    printf("X87 %s trial=%d ms=%.4f result=%016llx sw=%04x\n",
           name, trial, elapsed, (unsigned long long)bits, sw);
}

static void wide_division(int trial, uint64_t divisor) {
    double start = now();
    uint64_t lo = 0xd0071337U, hi = 3;
    for (int i = 0; i < 100000; ++i) {
        __asm__ volatile("divq %2" : "+a"(lo), "+d"(hi) : "r"(divisor) : "cc");
    }
    double elapsed = now() - start;
    printf("DIV d%llu trial=%d ms=%.4f result=%016llx:%016llx\n",
           (unsigned long long)divisor, trial, elapsed,
           (unsigned long long)hi, (unsigned long long)lo);
}

int main(void) {
    uint16_t saved;
    __asm__ volatile("fnstcw %0" : "=m"(saved));
    for (int trial = 0; trial < 6; ++trial) {
        sample("norm53", norm, 0x027f, 0x1p-13, trial);
        sample("add64", add, 0x037f, 0x1p-14, trial);
        sample("inexact53", add, 0x027f, 0.1, trial);
        sample("tiny64", add, 0x037f, 0x1p-60, trial);
        sample("round24", add, 0x007f, 0x1p-25, trial);
        sample("negative53", add, 0x027f, -0x1p-17, trial);
        sample("directed64", add, 0x077f, 0.1, trial);
        sample("wide53", add, 0x027f, 0x1p-300, trial);
        sample("fallback64", add, 0x0b7f, -0.1, trial);
        // The sign of the accumulator stays positive throughout this loop.
        sample("opposite64", add, 0x0b7f, -0x1.999999999999ap-20, trial);
        sample("truncate53", add, 0x0e7f, 0.1, trial);
        // Nearest can absorb this operand. Directed rounding must move the result.
        sample("subnormal53", add, 0x027f, 0x1p-1074, trial);
        sample("subnormalUp53", add, 0x0a7f, 0x1p-1074, trial);
        sample("mixed64", norm, 0x037f, 0.1, trial);
        wide_division(trial, 1000000007);
        wide_division(trial, 0x100000001ULL);
        wide_division(trial, 0xe4a83f55ad127b17ULL);
    }
    __asm__ volatile("fninit; fldcw %0" :: "m"(saved));
}
