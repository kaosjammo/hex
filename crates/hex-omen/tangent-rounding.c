// Compare the entire ST(0), ST(1) and status stream. Use the same input
// schedule as tangent_holdout in hex-charm, independent of the fit.
#include "trig-input.h"
#include <stdio.h>

typedef struct { ext one, t; uint16_t sw; } result;

static result sample(ext x, uint16_t cw) {
    result y;
    __asm__ volatile("fninit; fldcw %3; fldt %4; fptan; fnstsw %%ax; fstpt %0; fstpt %1"
                     : "=m"(y.one), "=m"(y.t), "=a"(y.sw)
                     : "m"(cw), "m"(x) : "memory", "st", "st(1)");
    return y;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc == 2) {
        // Native rounding probes for the independent coefficient check.
        unsigned long long m;
        unsigned e;
        while (scanf("%llx %x", &m, &e) == 2) {
            ext x = {m, e};
            result down = sample(x, 0x77f), near = sample(x, 0x37f);
            printf("%016llx %016llx\n", (unsigned long long)down.t.m, (unsigned long long)near.t.m);
        }
        return ferror(stdin) || ferror(stdout);
    }
    const uint16_t pc[] = {0x7f, 0x27f, 0x37f};
    uint64_t seed = UINT64_C(0x663cd082758360c3);
    char buf[32 * 44 + 1];
    buf[sizeof buf - 1] = 0;
    for (unsigned k = 0; k < 3; ++k) {
        for (unsigned i = 0; i < 65536; ++i) {
            ext x = trig_input(&seed, i);
            result y = sample(x, pc[k] | ((i & 3) << 10));
            char *p = buf + (i % 32) * 44;
            emit(p, y.one.e, 4);
            emit(p + 4, y.one.m, 16);
            emit(p + 20, y.t.e, 4);
            emit(p + 24, y.t.m, 16);
            emit(p + 40, y.sw, 4);
            if (i % 32 == 31)
                printf("TAN %u %u %s\n", k, i - 31, buf);
        }
    }
    __asm__ volatile("fninit" ::: "memory");
    return ferror(stdout);
}
