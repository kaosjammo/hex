// Standalone native experiment. No reference library is linked into HEX.
// Build with GCC on Linux x86-64 and system MPFR 4.2 or later.
#include <float.h>
#include <stdint.h>
#include <mpfr.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(LDBL_MANT_DIG == 64 && sizeof(long double) == 16, "need binary80");
enum op { SIN, COS, TAN, EXP, ATAN, LOG, LOG1P, SINCOS };
struct result {
    unsigned char first[10], second[10];
    uint16_t sw;
};

static struct result native(enum op op, double x, uint16_t cw) {
    double y = 2.0;
    struct result out = {0};
    uint16_t saved;
    // All tested inputs are in range, so FPTAN and FSINCOS push a value.
    // The test process owns the x87 stack. Keep it balanced at every call.
#define RUN(load, operation, save) \
    __asm__ volatile("fnstcw %[old]; fnclex; fldcw %[cw]; " load "fldl %[x]; " \
                     operation "; fnstsw %[sw]; " save "fstpt %[a]; fnclex; fldcw %[old]" \
                     : [old] "=&m"(saved), [sw] "=m"(out.sw), [a] "=m"(out.first), \
                       [b] "+m"(out.second) \
                     : [cw] "m"(cw), [x] "m"(x), [y] "m"(y) : "st", "st(1)", "memory")
    switch (op) {
    case SIN: RUN("", "fsin", ""); break;
    case COS: RUN("", "fcos", ""); break;
    case TAN: RUN("", "fptan", "fstpt %[b]; "); break;
    case EXP: RUN("", "f2xm1", ""); break;
    case ATAN: RUN("fldl %[y]; ", "fpatan", ""); break;
    case LOG: RUN("fldl %[y]; ", "fyl2x", ""); break;
    case LOG1P: RUN("fldl %[y]; ", "fyl2xp1", ""); break;
    case SINCOS: RUN("", "fsincos", "fstpt %[b]; "); break;
    }
#undef RUN
    if (out.sw & 0x041f) abort(); // Unexpected range rejection or non-PE exception.
    return out;
}

// Empirical candidate for the native reduction constant. A binary80
// significand with unbiased exponent -1..62 needs at most a 64-bit
// shift to express the input in units of 2^-65. The remainder is exact.
// The test inputs use binary64 values, widened without rounding by FLD.
static void reduce(mpfr_t angle, double v) {
    const __uint128_t half_pi = ((__uint128_t)3 << 64) | UINT64_C(0x243f6a8885a308d3);
    uint64_t bits;
    memcpy(&bits, &v, 8);
    int exponent = (int)((bits >> 52) & 2047) - 1023;
    if (exponent < -1 || exponent > 62) abort();
    uint64_t sig = (bits << 11) | (UINT64_C(1) << 63);
    __uint128_t scaled = (__uint128_t)sig << (exponent + 2);
    __uint128_t q = scaled / half_pi;
    __uint128_t r = scaled % half_pi;
    int borrow = r > half_pi / 2;
    if (borrow) { r = half_pi - r; ++q; }
    int sign = bits >> 63;
    int quadrant = (sign ? -1 : 1) * (int)(q & 3);
    mpfr_t small, full, check, period;
    mpfr_inits2(256, small, full, check, (mpfr_ptr)0);
    mpfr_init2(period, 66);
    mpfr_set_ui(small, r >> 64, MPFR_RNDN);
    mpfr_mul_2ui(small, small, 64, MPFR_RNDN);
    mpfr_add_ui(small, small, (uint64_t)r, MPFR_RNDN);
    mpfr_div_2ui(small, small, 65, MPFR_RNDN);
    if (borrow != sign) mpfr_neg(small, small, MPFR_RNDN);

    // Independently verify both the integer remainder and quadrant.
    long quotient;
    mpfr_const_pi(period, MPFR_RNDD);
    mpfr_div_2ui(period, period, 1, MPFR_RNDN);
    mpfr_set_d(full, v, MPFR_RNDN);
    mpfr_remquo(check, &quotient, full, period, MPFR_RNDN);
    if (!mpfr_equal_p(check, small) || quotient % 4 != quadrant) abort();
    // Put the quadrant back with a much wider approximation of pi.
    mpfr_const_pi(full, MPFR_RNDN);
    mpfr_mul_si(full, full, quadrant, MPFR_RNDN);
    mpfr_div_2ui(full, full, 1, MPFR_RNDN);
    mpfr_add(angle, full, small, MPFR_RNDN);
    mpfr_clears(small, full, check, period, (mpfr_ptr)0);
}

// Each transcendental result has 64 significant bits. Multiplication by two
// is exact here, including after rounding a logarithm.
static long double reference(enum op op, double v, mpfr_rnd_t rc, int reduced) {
    mpfr_t x, z;
    mpfr_init2(x, 256);
    mpfr_init2(z, 64);
    if (reduced) reduce(x, v);
    else mpfr_set_d(x, v, MPFR_RNDN);
    switch (op) {
    case SINCOS:
    case SIN: mpfr_sin(z, x, rc); break;
    case COS: mpfr_cos(z, x, rc); break;
    case TAN: mpfr_tan(z, x, rc); break;
    case EXP: mpfr_exp2m1(z, x, rc); break;
    case ATAN:
        mpfr_set_ui(z, 2, MPFR_RNDN);
        mpfr_atan2(z, z, x, rc);
        break;
    case LOG:
    case LOG1P:
        if (op == LOG) mpfr_log2(z, x, rc);
        else mpfr_log2p1(z, x, rc);
        mpfr_mul_2ui(z, z, 1, rc);
        break;
    }
    long double answer = mpfr_get_ld(z, MPFR_RNDN);
    mpfr_clears(x, z, (mpfr_ptr)0);
    return answer;
}

static int same(const struct result *a, const struct result *b) {
    return memcmp(a->first, b->first, 10) == 0 &&
           memcmp(a->second, b->second, 10) == 0 && !((a->sw ^ b->sw) & 0x063f);
}

// Fit only on these 512 samples. Evaluate the candidate separately on
// the seeded samples below. Several bit widths can encode the same value.
static int sweep(void) {
    puts("bits,rounding,period_hex,n,matching_sines");
    for (int prec = 60; prec <= 84; ++prec) {
        for (int up = 0; up <= 1; ++up) {
            mpfr_t period, exact, x, shift, y, z;
            mpfr_init2(period, prec);
            mpfr_inits2(256, exact, x, shift, y, (mpfr_ptr)0);
            mpfr_init2(z, 64);
            mpfr_const_pi(period, up ? MPFR_RNDU : MPFR_RNDD);
            mpfr_div_2ui(period, period, 1, MPFR_RNDN);
            mpfr_const_pi(exact, MPFR_RNDN);
            mpfr_div_2ui(exact, exact, 1, MPFR_RNDN);
            int match = 0;
            for (int i = 0; i < 512; ++i) {
                double v = (512.0 + i) * 0x1.1a1p49;
                mpfr_set_d(x, v, MPFR_RNDN);
                long q;
                mpfr_remquo(y, &q, x, period, MPFR_RNDN);
                mpfr_mul_si(shift, exact, q % 4, MPFR_RNDN);
                mpfr_add(y, y, shift, MPFR_RNDN);
                mpfr_sin(z, y, MPFR_RNDN);
                long double want = mpfr_get_ld(z, MPFR_RNDN);
                struct result r = native(SIN, v, 0x37f);
                match += !memcmp(&want, r.first, 10);
            }
            mpfr_printf("%d,%s,%Ra,512,%d\n", prec, up ? "up" : "down", period, match);
            mpfr_clears(period, exact, x, shift, y, z, (mpfr_ptr)0);
        }
    }
    return 0;
}

// If tiny F2XM1 is a single rounded product x*K, downward rounding
// gives a lower bound on K and upward rounding an upper bound. Keep
// x in [1, 1.25) times 2^e so both outputs have exponent e-1.
// For binary80 significands m and t this bounds K by t/(2*m).
static int tiny_exp(void) {
    enum { N = 8192 };
    const int exps[] = {-100, -300, -1000};
    puts("exponent,inputs,lower_m,lower_t,upper_m,upper_t,disjoint,down_math_diff,up_math_diff");
    for (size_t i = 0; i < sizeof(exps) / sizeof(*exps); ++i) {
        int e = exps[i], diff[2] = {0};
        uint64_t seed = UINT64_C(0x6b34f58901b31c9a);
        uint64_t m[2] = {0}, t[2] = {0};
        for (int n = 0; n < N; ++n) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            uint64_t bits = ((uint64_t)(e + 1023) << 52) | (seed >> 14);
            uint64_t sig = (UINT64_C(1) << 63) | (bits << 11);
            double x;
            memcpy(&x, &bits, 8);
            for (int up = 0; up <= 1; ++up) {
                struct result a = native(EXP, x, up ? 0xb7f : 0x77f);
                long double ref = reference(EXP, x, up ? MPFR_RNDU : MPFR_RNDD, 0);
                diff[up] += memcmp(&ref, a.first, 10) != 0;
                uint64_t out;
                uint16_t se;
                memcpy(&out, a.first, 8);
                memcpy(&se, a.first + 8, 2);
                if (se != 16383 + e - 1) abort();
                __uint128_t left = (__uint128_t)out * m[up];
                __uint128_t right = (__uint128_t)t[up] * sig;
                if (!n || (up ? left < right : left > right)) {
                    m[up] = sig;
                    t[up] = out;
                }
            }
        }
        int disjoint = (__uint128_t)t[0] * m[1] > (__uint128_t)t[1] * m[0];
        printf("%d,%d,%016lx,%016lx,%016lx,%016lx,%d,%d,%d\n",
               e, N, m[0], t[0], m[1], t[1], disjoint, diff[0], diff[1]);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--tiny-exp")) return tiny_exp();
    if (argc == 2 && !strcmp(argv[1], "--sweep")) return sweep();
    if (argc != 1) return 2;
    const char *names[] = {"fsin","fcos","fptan","f2xm1","fpatan","fyl2x","fyl2xp1","fsincos"};
    const mpfr_rnd_t modes[] = {MPFR_RNDN, MPFR_RNDD, MPFR_RNDU, MPFR_RNDZ};
    const int exps[] = {-1, 20, 58};
    enum { N = 2048 };
    puts("instruction,exponent,rc,n,math_differences,pc24_differences,pc53_differences,split_differences,reduced_differences");
    for (enum op op = SIN; op <= SINCOS; ++op) {
        int trig = op == SIN || op == COS || op == TAN || op == SINCOS;
        for (int band = 0; band < (trig ? 3 : 1); ++band) {
            int e = op == LOG1P ? -3 : exps[band];
            for (int rc = 0; rc < 4; ++rc) {
                int math = 0, p24 = 0, p53 = 0, split = 0, reduced = 0;
                uint64_t seed = UINT64_C(0x25a4d13d0782f67);
                for (int n = 0; n < N; ++n) {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    uint64_t bits = ((uint64_t)(e + 1023) << 52) | (seed & ((UINT64_C(1) << 52) - 1));
                    if (op != LOG && (n & 1)) bits |= UINT64_C(1) << 63;
                    double x;
                    memcpy(&x, &bits, 8);
                    uint16_t base = 0x007f | (rc << 10);
                    struct result a = native(op, x, base | 0x300);
                    struct result b = native(op, x, base);
                    struct result c = native(op, x, base | 0x200);
                    p24 += !same(&a, &b);
                    p53 += !same(&a, &c);
                    long double ref = reference(op, x, modes[rc], 0);
                    int diff = memcmp(&ref, a.first, 10) != 0;
                    if (op == SINCOS) {
                        long double cosine = reference(COS, x, modes[rc], 0);
                        diff |= memcmp(&cosine, a.second, 10) != 0;
                        struct result s = native(SIN, x, base | 0x300);
                        struct result t = native(COS, x, base | 0x300);
                        split += memcmp(a.first, s.first, 10) != 0 || memcmp(a.second, t.first, 10) != 0;
                    } else if (op == TAN) {
                        long double one = 1;
                        if (memcmp(&one, a.second, 10) != 0) abort();
                    }
                    math += diff;
                    if (trig) {
                        long double r = reference(op, x, modes[rc], 1);
                        int differs = memcmp(&r, a.first, 10) != 0;
                        if (op == SINCOS) {
                            long double c_ref = reference(COS, x, modes[rc], 1);
                            differs |= memcmp(&c_ref, a.second, 10) != 0;
                        }
                        reduced += differs;
                    }
                }
                printf("%s,%d,%d,%d,%d,%d,%d,%d,", names[op], e, rc, N, math, p24, p53, split);
                if (trig) printf("%d\n", reduced);
                else puts("");
            }
        }
    }
}
