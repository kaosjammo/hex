// Native and Windows probes for FPATAN. Keep results in binary80 and
// read status before the final pop. The fit and comparison use disjoint
// input schedules.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint64_t m; uint16_t e; } ext;
static const uint64_t j = UINT64_C(1) << 63;

static ext sample(ext x, ext y, uint16_t cw, uint16_t *sw) {
    ext out;
    __asm__ volatile("fninit; fldcw %2; fldt %3; fldt %4; fpatan; fnstsw %%ax; fstpt %0"
                     : "=m"(out), "=a"(*sw) : "m"(cw), "m"(y), "m"(x)
                     : "memory", "st", "st(1)");
    return out;
}

static uint64_t next(uint64_t *seed) {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    return *seed;
}

static void emit(char *p, uint64_t v, int digits) {
    while (digits) {
        p[--digits] = "0123456789abcdef"[v & 15];
        v >>= 4;
    }
}

#ifndef _WIN32
static int fit(void) {
    for (unsigned gap = 1; gap <= 6; ++gap) {
        for (unsigned i = 0; i < 32768; ++i) {
            ext x = {j, 0x3fff};
            ext y = {j + i * ((j - 1) / 32768) + 0x817639, 0x3fff - gap};
            uint16_t sw;
            ext down = sample(x, y, 0x77f, &sw);
            ext near = sample(x, y, 0x37f, &sw);
            if (down.e != near.e || near.m - down.m > 1) return 1;
            printf("%u %016llx %u %016llx %016llx\n", gap, (unsigned long long)y.m,
                   (unsigned)down.e, (unsigned long long)down.m, (unsigned long long)near.m);
        }
    }
    return ferror(stdout);
}
#endif

int main(int argc, char **argv) {
#ifndef _WIN32
    if (argc == 2 && !strcmp(argv[1], "--fit")) return fit();
#endif
    int boundaries = argc == 2 && !strcmp(argv[1], "--boundaries");
    if (argc != 1 && !boundaries) return 1;
    const uint16_t pc[] = {0x7f, 0x27f, 0x37f};
    uint64_t seed = boundaries ? UINT64_C(0x99567f4af6ea8549) : UINT64_C(0x37cb59ed0b94f7cf);
    char row[64 * 24 + 1];
    row[sizeof row - 1] = 0;
    for (unsigned band = 0; band < 8; ++band) {
        for (unsigned i = 0; i < 131072; ++i) {
            ext x = {next(&seed) | j, 0x3fff};
            ext y = {next(&seed) | j, 0x3fff};
            if (boundaries) {
                uint64_t delta = y.m & 0x1fff;
                switch (band) {
                case 0: y.m = (x.m + delta - 4096) | j; break;
                case 1:
                    y.m = UINT64_MAX - (x.m & 0x1fff);
                    y.e = 0x3ffe;
                    x.m = j + delta;
                    break;
                case 2: x.m = j; y.e = 0x3ffe; break;
                case 3: y.e = 0x3fda + delta % 6; break;
                case 4: y.e = 1; break;
                case 5: x.e = 0x403d + delta % 5; y.e = 1; break;
                case 6: x.e = 0x7ffe; break;
                case 7: x.e = 1; y.e = 0; y.m |= 1; break;
                }
                if (i & 16) {
                    ext tmp = x;
                    x = y;
                    y = tmp;
                }
            } else switch (band) {
            case 1: y.e = 0x3ff8 + next(&seed) % 15; break;
            case 2: y.e = 0x3fb7 + next(&seed) % 145; break;
            case 3:
                x.e = 1 + next(&seed) % 32766;
                y.e = 1 + next(&seed) % 32766;
                break;
            case 4: x.e = y.e = 0; break;
            case 5: y.e = 0; break;
            case 6: x.e = 0; break;
            case 7: y.m = (x.m + (i >> 4) - 4096) | j; break;
            }
            if (!x.e) x.m &= ~j;
            if (!y.e) y.m &= ~j;
            x.e |= (i & 4) << 13;
            y.e |= (i & 8) << 12;
            uint16_t sw;
            ext a = sample(x, y, pc[(i / 16) % 3] | ((i & 3) << 10), &sw);
            char *p = row + (i % 64) * 24;
            emit(p, a.e, 4);
            emit(p + 4, a.m, 16);
            emit(p + 20, sw, 4);
            if (i % 64 == 63)
                printf("ATAN %u %u %s\n", band, i - 63, row);
        }
    }
    __asm__ volatile("fninit" ::: "memory");
    return ferror(stdout);
}
