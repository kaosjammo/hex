// Compile for native Linux calibration and for the independent Windows
// guest comparison. Never pass a measured result into the translator.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct { uint64_t m; uint16_t e; } ext;

static ext sample(ext x, uint16_t cw, uint16_t *sw) {
    ext out;
    __asm__ volatile("fninit; fldcw %2; fldt %3; f2xm1; fnstsw %%ax; fstpt %0"
                     : "=m"(out), "=a"(*sw) : "m"(cw), "m"(x) : "memory", "st");
    return out;
}

static void emit_hex(char *p, uint64_t v, int digits) {
    while (digits) {
        p[--digits] = "0123456789abcdef"[v & 15];
        v >>= 4;
    }
}

int main(int argc, char **argv) {
    uint16_t sw;
#ifndef _WIN32
    // Sweep the significand at a fixed exponent for fit-x87-exp.py.
    if (argc == 6) {
        uint16_t exponent = strtoul(argv[5], NULL, 0);
        uint64_t m = strtoull(argv[1], NULL, 0), step = strtoull(argv[2], NULL, 0);
        unsigned count = strtoul(argv[3], NULL, 0), cw = strtoul(argv[4], NULL, 0);
        for (unsigned i = 0; i < count; ++i, m += step) {
            ext y = sample((ext){m, exponent}, cw, &sw);
            fwrite(&y.m, sizeof y.m, 1, stdout);
        }
        return ferror(stdout);
    }
#endif
    // Mirror tiny_exp_holdout and polynomial_exp_holdout in HEX.
    const uint64_t j = UINT64_C(1) << 63;
    const uint16_t pc[] = {0x7f, 0x27f, 0x37f};
    uint64_t seed = UINT64_C(0x4c9e1a6fd904b7a3);
    char buf[64 * 24 + 1];
    buf[sizeof buf - 1] = 0;
    for (unsigned k = 0; k < 6; ++k) {
        if (k == 3) seed = UINT64_C(0xa743fd15e93b7821);
        for (unsigned i = 0; i < 65536; ++i) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            uint16_t e;
            unsigned band = (i >> 3) & 7;
            if (k >= 3) {
                unsigned gap = band < 4 ? 1 : band == 4 ? 2 : band == 5 ? 33 : 1 + (seed >> 40) % 33;
                e = 16383 - gap;
            } else switch (band) {
            case 0: e = 0; break;
            case 1: e = 1; break;
            case 2: e = 16383 - 34; break;
            case 3: e = 16383 - 35; break;
            case 4: e = 16383 - 67; break;
            case 5: e = 16383 - 68; break;
            default: e = 1 + (seed >> 40) % (16383 - 34); break;
            }
            ext x = {e ? seed | j : seed & ~j, e | ((i & 4) << 13)};
            if (k >= 3 && !band) x.m = UINT64_MAX - (seed & 0xfffff);
            ext y = sample(x, pc[k % 3] | ((i & 3) << 10), &sw);
            char *p = buf + (i % 64) * 24;
            emit_hex(p, y.e, 4);
            emit_hex(p + 4, y.m, 16);
            emit_hex(p + 20, sw, 4);
            if (i % 64 == 63)
                printf("EXP %u %u %s\n", k, i - 63, buf);
        }
    }
    __asm__ volatile("fninit" ::: "memory");
    return ferror(stdout);
}
