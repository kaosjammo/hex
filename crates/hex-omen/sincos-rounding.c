// Replay the sincos_holdout stream in the native and Windows guests.
// Record each instruction separately, before any pop can change C1.
#include "trig-input.h"
#include <stdio.h>


static void value(char *p, ext x) {
    emit(p, x.e, 4);
    emit(p + 4, x.m, 16);
}

static void sample(char *p, ext x, uint16_t cw) {
    ext s, c;
    uint16_t sw;
    __asm__ volatile("fninit; fldcw %2; fldt %3; fsin; fnstsw %%ax; fstpt %0"
                     : "=m"(s), "=a"(sw) : "m"(cw), "m"(x) : "memory", "st");
    value(p, s);
    emit(p + 20, sw, 4);
    __asm__ volatile("fninit; fldcw %2; fldt %3; fcos; fnstsw %%ax; fstpt %0"
                     : "=m"(c), "=a"(sw) : "m"(cw), "m"(x) : "memory", "st");
    value(p + 24, c);
    emit(p + 44, sw, 4);
    __asm__ volatile("fninit; fldcw %3; fldt %4; fsincos; fnstsw %%ax; fstpt %0; fstpt %1"
                     : "=m"(c), "=m"(s), "=a"(sw)
                     : "m"(cw), "m"(x) : "memory", "st", "st(1)");
    value(p + 48, c);
    value(p + 68, s);
    emit(p + 88, sw, 4);
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc == 2) {
        // Native reference for the polynomial sensitivity checks.
        unsigned long long m;
        unsigned e;
        while (scanf("%llx %x", &m, &e) == 2) {
            char row[93] = {0};
            sample(row, (ext){m, e}, 0x77f);
            puts(row);
            sample(row, (ext){m, e}, 0x37f);
            puts(row);
        }
        return ferror(stdin) || ferror(stdout);
    }
    const uint16_t pc[] = {0x7f, 0x27f, 0x37f};
    uint64_t seed = UINT64_C(0xb43fe883cdf80c67);
    char buf[16 * 92 + 1];
    buf[sizeof buf - 1] = 0;
    for (unsigned k = 0; k < 3; ++k) {
        for (unsigned i = 0; i < 65536; ++i) {
            ext x = trig_input(&seed, i);
            sample(buf + (i % 16) * 92, x, pc[k] | ((i & 3) << 10));
            if (i % 16 == 15)
                printf("SINCOS %u %u %s\n", k, i - 15, buf);
        }
    }
    __asm__ volatile("fninit" ::: "memory");
    return ferror(stdout);
}
