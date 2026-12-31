// Standalone native FYL2XP1 experiment. Only the ten guest bytes of each
// x87 operand are significant. Run on x86-64 with GCC and MPFR.
#include <mpfr.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct { uint64_t m; uint16_t e; } ext;

static uint64_t next(uint64_t *s) {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    return *s | (UINT64_C(1) << 63);
}

// Suppose the processor first computes L = |log2(1+x)| and then multiplies
// by y. Truncating the final product bounds L in [out/y, (out + ulp)/y).
// Intersect the intervals for many different positive multipliers.
static void bounds(ext x, uint64_t *seed, mpfr_t lower, mpfr_t upper) {
    mpfr_t y, a, ulp;
    mpfr_inits2(200, y, a, ulp, (mpfr_ptr)0);
    mpfr_set_inf(lower, -1);
    mpfr_set_inf(upper, 1);
    for (int i = 0; i < 96; ++i) {
        ext b = {next(seed), 16383}, out;
        const uint16_t cw = 0xf7f;
        uint16_t sw;
        __asm__ volatile("fninit; fldcw %2; fldt %4; fldt %3; fyl2xp1; "
                         "fnstsw %%ax; fstpt %0; fninit"
                         : "=m"(out), "=a"(sw) : "m"(cw), "m"(x), "m"(b)
                         : "memory", "st", "st(1)");
        if ((sw & 0x063f) != 0x20 || (x.e ^ out.e) >> 15) abort();
        int shift = (out.e & 32767) - 16383 - 63;
        mpfr_set_ui_2exp(y, b.m, -63, MPFR_RNDN);
        mpfr_set_ui_2exp(a, out.m, shift, MPFR_RNDN);
        mpfr_div(ulp, a, y, MPFR_RNDD);
        mpfr_max(lower, lower, ulp, MPFR_RNDN);
        mpfr_set_ui_2exp(ulp, 1, shift, MPFR_RNDN);
        mpfr_add(a, a, ulp, MPFR_RNDN);
        mpfr_div(a, a, y, MPFR_RNDU);
        mpfr_min(upper, upper, a, MPFR_RNDN);
    }
    mpfr_clears(y, a, ulp, (mpfr_ptr)0);
}

int main(void) {
    mpfr_t x, lo, hi, a, b, log, ln2, tail, t, linear, scale;
    mpfr_inits2(200, x, lo, hi, a, b, log, ln2, tail, (mpfr_ptr)0);
    mpfr_inits2(68, t, linear, scale, (mpfr_ptr)0);
    mpfr_const_log2(ln2, MPFR_RNDN);
    mpfr_ui_div(scale, 1, ln2, MPFR_RNDN);
    uint64_t seed = UINT64_C(0xa62b0ad624ee6f01);
    int total = 0, excluded[3] = {0}, unique[3] = {0};
    puts("t,residual,shift");
    for (int i = 0; i < 32000; ++i) {
        ext arg = {next(&seed), 16383 - (2 + i % 5)};
        if (i & 8) arg.e |= 32768;
        mpfr_set_ui_2exp(x, arg.m, (arg.e & 32767) - 16383 - 63, MPFR_RNDN);
        if (arg.e >> 15) mpfr_neg(x, x, MPFR_RNDN);
        mpfr_add_ui(t, x, 2, MPFR_RNDN);
        mpfr_div(t, x, t, MPFR_RNDN);
        mpfr_abs(t, t, MPFR_RNDN);
        // Restrict the fit to the reduced interval near one.
        if (mpfr_cmp_d(t, 0.171573) >= 0) {
            for (int j = 0; j < 96; ++j) next(&seed);
            continue;
        }
        ++total;
        bounds(arg, &seed, lo, hi);
        mpfr_log2p1(log, x, MPFR_RNDN);
        int shift = 68 - mpfr_get_exp(log);
        // Test successively finer grids. Round each upper endpoint
        // upwards before subtracting one to keep the interval half-open.
        for (int k = 0; k < 3; ++k) {
            mpfr_mul_2si(a, lo, shift + k - 1, MPFR_RNDN);
            mpfr_mul_2si(b, hi, shift + k - 1, MPFR_RNDN);
            mpfr_ceil(a, a);
            mpfr_ceil(b, b);
            mpfr_sub_ui(b, b, 1, MPFR_RNDN);
            int cmp = mpfr_cmp(a, b);
            excluded[k] += cmp > 0;
            unique[k] += cmp == 0;
            if (k != 1 || cmp != 0) continue;
            // Remove the separately rounded linear term and the ideal
            // higher-order series. The residual includes final rounding.
            mpfr_mul(linear, t, scale, MPFR_RNDN);
            mpfr_mul_2si(linear, linear, shift + 1, MPFR_RNDN);
            mpfr_sub(a, a, linear, MPFR_RNDN);
            mpfr_atanh(tail, t, MPFR_RNDN);
            mpfr_sub(tail, tail, t, MPFR_RNDN);
            mpfr_div(tail, tail, ln2, MPFR_RNDN);
            mpfr_mul_2si(tail, tail, shift + 1, MPFR_RNDN);
            mpfr_sub(a, a, tail, MPFR_RNDN);
            mpfr_printf("%.12Rf,%.7Rf,%d\n", t, a, shift);
        }
    }
    fprintf(stderr, "bits,inputs,no_candidate,unique,multiple\n");
    for (int k = 0; k < 3; ++k)
        fprintf(stderr, "%d,%d,%d,%d,%d\n", 67+k, total, excluded[k], unique[k],
                total - excluded[k] - unique[k]);
    mpfr_clears(x, lo, hi, a, b, log, ln2, tail, t, linear, scale, (mpfr_ptr)0);
}
