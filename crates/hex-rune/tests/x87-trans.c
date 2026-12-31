// Compile the same x86-64 inputs for native Linux and the Windows guest.
// Capture SW before either pop. Print only outside the timed loops.
#include <stdint.h>
#include <stdio.h>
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
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec * 1e-6;
}
#endif

typedef struct { uint64_t m; uint16_t e; } ext;
static const char *names[] = {"fsin", "fcos", "fsincos", "fptan",
                              "f2xm1", "fpatan", "fyl2x", "fyl2xp1"};

static void sample(int op, int index, ext x, ext y, uint16_t cw, int count) {
    ext a = {0}, b = {0};
    uint16_t sw;
    __asm__ volatile("fninit; fldcw %0" :: "m"(cw) : "memory");
    double start = now();
#define LOOP(first, insn, extra) \
    for (int i = 0; i < count; ++i) \
        __asm__ volatile(first "fldt %3; " insn "; fnstsw %0; " extra "fstpt %1" \
            : "=m"(sw), "=m"(a), "+m"(b) : "m"(x), "m"(y) : "st", "st(1)")
    switch (op) {
    case 0: LOOP("", "fsin", ""); break;
    case 1: LOOP("", "fcos", ""); break;
    case 2: LOOP("", "fsincos", "fstpt %2; "); break;
    case 3: LOOP("", "fptan", "fstpt %2; "); break;
    case 4: LOOP("", "f2xm1", ""); break;
    case 5: LOOP("fldt %4; ", "fpatan", ""); break;
    case 6: LOOP("fldt %4; ", "fyl2x", ""); break;
    case 7: LOOP("fldt %4; ", "fyl2xp1", ""); break;
    default: return;
    }
    double elapsed = now() - start;
    __asm__ volatile("fninit" ::: "memory");
    printf("TRANS %s %d %04x %04x%016llx %04x%016llx %04x %04x%016llx %04x%016llx %d %.5f\n",
           names[op], index, cw, x.e, (unsigned long long)x.m, y.e, (unsigned long long)y.m, sw,
           a.e, (unsigned long long)a.m, b.e, (unsigned long long)b.m, count, elapsed);
}

// Same independent streams as logarithm_holdout and logarithm_boundaries in the Rust
// tests. Emit every ten-byte result and status, grouped to limit I/O.
static uint64_t s = UINT64_C(0x2674cc0931bd87ae);
static uint64_t next_word(void) {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    return s;
}

static void emit_hex(char *dest, uint64_t v, int digits) {
    while (digits) {
        dest[--digits] = "0123456789abcdef"[v & 15];
        v >>= 4;
    }
}

static void log_holdout(int plus, int band, int wide) {
    const uint64_t j = UINT64_C(1) << 63;
    const uint16_t pc[] = {0x7f, 0x27f, 0x37f};
    char buf[64 * 24 + 1];
    buf[sizeof buf - 1] = 0;
    for (int i = 0; i < (wide ? 262144 : 32768); ++i) {
        uint16_t sx = (next_word() >> 48) & 0x8000;
        uint64_t raw = next_word();
        ext x = {raw | j, 0}, y, out;
        if (band == (wide ? 4 : 2)) x.m = (raw & ~j) | 1;
        if (plus) {
            x.e = sx;
            if (!band) x.e |= 0x3ffc - next_word() % 6;
            if (band == 1) x.e |= 1 + next_word() % 0x3ff6;
        } else {
            if (!band) x.e = 0x3ffe + (next_word() & 1);
            if (band == 1) x.e = 1 + next_word() % 0x7ffe;
        }
        if (wide && band == 2) {
            if (plus) x = (ext){UINT64_C(0xd413cccfe7799211) - (raw & 0x1fffff), 0x3ffd};
            else x = (ext){UINT64_C(0xb504f333f9de6484) + (raw & 0x1fffff) - 0x100000,
                           0x3ffe + (next_word() & 1)};
        }
        if (wide && band == 3) {
            if (plus) x = (ext){UINT64_C(0x95f619980c4336f7) - (raw & 0x1fffff), 0xbffd};
            else x = (ext){i % 2 ? UINT64_MAX - (raw & 0x1fffff) : j + (raw & 0x1fffff),
                           0x3fff - i % 2};
        }
        y.m = i % 5 == 0 ? j : next_word() | j;
        y.e = (next_word() >> 48) & 0x8000;
        y.e |= 0x3fb7 + next_word() % 145;
        uint16_t sw, cw = pc[(i / 4) % 3] | ((i & 3) << 10);
#define LOG_OP(insn) __asm__ volatile("fninit; fldcw %2; fldt %3; fldt %4; " insn \
            "; fnstsw %%ax; fstpt %0" : "=m"(out), "=a"(sw) \
            : "m"(cw), "m"(y), "m"(x) : "memory", "st", "st(1)")
        if (plus) LOG_OP("fyl2xp1");
        else LOG_OP("fyl2x");
#undef LOG_OP
        char *p = buf + (i % 64) * 24;
        emit_hex(p, out.e, 4);
        emit_hex(p + 4, out.m, 16);
        emit_hex(p + 20, sw, 4);
        if (i % 64 == 63)
            printf("LOG %s %d %d %s\n", names[6 + plus], band, i - 63, buf);
    }
    __asm__ volatile("fninit" ::: "memory");
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc == 2) {
        s = UINT64_C(0x3de4ff0921c01baa);
        for (int plus = 0; plus < 2; ++plus)
            for (int band = 0; band < 5; ++band)
                log_holdout(plus, band, 1);
        return ferror(stdout);
    }
    if (argc != 1) return 1;
    const uint64_t j = UINT64_C(1) << 63;
    for (int op = 0; op < 8; ++op) {
        for (int band = 0; band < 5; ++band) {
            if ((op == 4 || op == 7) && band == 1) continue;
            uint64_t seed = UINT64_C(0x3f05a9c208b73654);
            for (int i = 0; i < 64; ++i) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                uint16_t exponents[] = {0x3ffe, 0x3fff + i % 63, 0x3ffe - i % 36,
                                        (seed >> 32) % 0x3fdc, 0};
                ext x = {band == 4 ? (seed & ~j) | 1 : seed | j,
                         exponents[band] | ((i & 4) << 13)};
                if (op == 6) x.e &= 0x7fff;
                if (op == 7 && band <= 2) x.e -= 2;
                ext y = {(seed << 17) | (seed >> 47) | j, (0x3feb + i % 41) | ((i & 8) << 12)};
                sample(op, 64 * band + i, x, y, 0x37f | ((i & 3) << 10), 1);
            }
        }
        ext x = {UINT64_C(0xa345678901234567), 0x3ffe};
        if (op >= 4) x = (ext){j, 0x3ffd};
        ext y = {j, 0x4000};
        for (int trial = 0; trial < 6; ++trial)
            sample(op, 320 + trial, x, y, 0x37f, 100000);
    }
    for (int plus = 0; plus < 2; ++plus)
        for (int band = 0; band < 3; ++band)
            log_holdout(plus, band, 0);
    return 0;
}
