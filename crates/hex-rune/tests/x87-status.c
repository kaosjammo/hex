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

// Accumulate each observation, including the carry transferred from C0.
// The last kernel repeats the comparison as well as the status transfer.
static void probe(unsigned kind, int trial) {
    static const char *names[] = {"statusAX", "statusMemory", "clearStatus", "compareCarry"};
    uint64_t result = 0, left = 262144;
    uint16_t sw, saved;
    uint32_t pair;
    double start = now();
#define RUN(body) __asm__ volatile( \
    "fnstcw %[saved]; fninit; fld1; fldz; fcom %%st(1); 1: " body " subq $1,%[n]; jnz 1b; " \
    "fnstsw %[sw]; fninit; fldcw %[saved]" \
    : [saved] "=&m"(saved), [n] "+&r"(left), [result] "+&r"(result), [sw] "=m"(sw), [pair] "=m"(pair) \
    : [buf] "r"(&pair) : "rax", "st", "st(1)", "cc", "memory")
    switch (kind) {
    case 0: RUN("fnstsw %%ax; sahf; adcq $0,%[result];"); break;
    case 1: RUN("fnstcw (%[buf]); fnstsw 2(%[buf]); movl (%[buf]),%%eax; addq %%rax,%[result];"); break;
    case 2: RUN("fnclex; fnstsw %%ax; movzwl %%ax,%%eax; addq %%rax,%[result];"); break;
    default: RUN("fcom %%st(1); fnstsw %%ax; sahf; adcq $0,%[result];"); break;
    }
#undef RUN
    double elapsed = now() - start;
    printf("X87 %s trial=%d ms=%.4f result=%016llx sw=%04x\n",
           names[kind], trial, elapsed, (unsigned long long)result, sw);
}

int main(void) {
    for (int trial = 0; trial < 6; ++trial)
        for (unsigned k = 0; k < 4; ++k) probe(k, trial);
    return ferror(stdout);
}
