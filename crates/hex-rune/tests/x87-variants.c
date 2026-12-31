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

// Hold the iteration count fixed and vary the expression around the
// arithmetic. Each trial starts with an empty stack and a fresh CW.
#define BALANCED(name, body) \
__attribute__((noinline)) static double name(double value, double step) { \
    for (int i = 0; i < 100000; ++i) { \
        double out; \
        __asm__ volatile("fldl %1; " body "; fstpl %0" \
                         : "=m"(out) : "m"(value), "m"(step) : "st", "st(1)"); \
        value = out; \
    } \
    return value; \
}
BALANCED(multiply, "fldl %2; fmulp")
BALANCED(add_mem, "faddl %2")
BALANCED(sub_mem, "fsubl %2")
BALANCED(div_mem, "fdivl %2")
BALANCED(root, "fsqrt")

__attribute__((noinline)) static double live_add(double value, double step) {
    unsigned n = 100000;
    __asm__ volatile("fldl %0; 1: faddl %2; dec %1; jnz 1b; fstpl %0"
                     : "+m"(value), "+&r"(n) : "m"(step) : "st", "cc");
    return value;
}

__attribute__((noinline)) static double changing(double value, double step) {
    for (int i = 0; i < 100000; ++i) {
        double out;
        double delta = i & 1 ? step : step * 2;
        __asm__ volatile("fldl %1; fldl %2; faddp; fstpl %0"
                         : "=m"(out) : "m"(value), "m"(delta) : "st", "st(1)");
        value = out;
    }
    return value;
}

__attribute__((noinline)) static double control(double value, double step) {
    for (int i = 0; i < 100000; ++i) {
        double out;
        uint16_t cw = i & 1 ? 0x027f : 0x007f;
        __asm__ volatile("fldcw %3; fldl %1; fldl %2; faddp; fstpl %0"
                         : "=m"(out) : "m"(value), "m"(step), "m"(cw) : "st", "st(1)");
        value = out;
    }
    return value;
}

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

int main(void) {
    uint16_t saved;
    __asm__ volatile("fnstcw %0" : "=m"(saved));
    for (int trial = 0; trial < 6; ++trial) {
        sample("multiply53", multiply, 0x027f, 0x1.00001p0, trial);
        sample("memoryAdd53", add_mem, 0x027f, 0x1p-17, trial);
        sample("memorySub53", sub_mem, 0x027f, 0x1p-17, trial);
        sample("memoryDiv53", div_mem, 0x027f, 0x1.00001p0, trial);
        sample("root53", root, 0x027f, 0, trial);
        sample("liveAdd64", live_add, 0x037f, 0.1, trial);
        sample("changing53", changing, 0x027f, 0x1p-17, trial);
        sample("switchPC", control, 0x027f, 0x1p-25, trial);
    }
    __asm__ volatile("fninit; fldcw %0" :: "m"(saved));
    return ferror(stdout);
}
