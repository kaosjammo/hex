// Infer an effective scale from tiny positive binary80 arguments.
// Build on x86-64 Linux with GCC and GMP. No guest code is involved.
#include <stdint.h>
#include <stdio.h>
#include <gmp.h>

typedef struct { uint64_t m; uint16_t e; } ext;
static const uint64_t j = UINT64_C(1) << 63;

static uint64_t tangent(uint64_t m, uint16_t cw) {
    ext x = {m, 16383 - 300}, t;
    __asm__ volatile("fninit; fldcw %1; fldt %2; fptan; fstp %%st(0); fstpt %0; fninit"
                     : "=m"(t) : "m"(cw), "m"(x) : "st", "st(1)", "memory");
    return t.m;
}

static int direction(uint64_t m) {
    uint64_t down = tangent(m, 0x77f), up = tangent(m, 0xb7f);
    return (up > m) - (down < m);
}

// Compare round-to-nearest-even(m * scale) / scale with m. A full
// integer product avoids relying on the translator's carry threshold.
static int predict(mpz_t product, mpz_t scale, uint64_t m, int bits) {
    mpz_mul_ui(product, scale, m);
    unsigned shift = mpz_sizeinbase(product, 2) - bits;
    if (mpz_divisible_2exp_p(product, shift))
        return 0;
    if (!mpz_tstbit(product, shift - 1))
        return -1;
    return (!mpz_divisible_2exp_p(product, shift - 1) || mpz_tstbit(product, shift)) ? 1 : -1;
}

int main(void) {
    // For m = 2^63 + 2^i below the first exponent change, the discarded
    // fraction is frac(scale * 2^i / 2^63). Its leading bit determines
    // the direction except at a tie, where the last non-zero phase is 1/2.
    uint64_t low = 0;
    for (int i = 62; i >= 0; --i) {
        int d = direction(j | (UINT64_C(1) << i));
        if (d > 0 || (!low && d != 0))
            low |= UINT64_C(1) << (62 - i);
    }
    enum { count = 50000 };
    static uint64_t input[count];
    static int observed[count];
    uint64_t seed = UINT64_C(0x3465fa1b9c075ae1);
    for (int i = 0; i < count; ++i) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        input[i] = seed | j;
        observed[i] = direction(input[i]);
    }
    mpz_t product, scale;
    mpz_inits(product, scale, NULL);
    puts("bits,scale_hex,matching_directions");
    for (int bits = 64; bits <= 72; ++bits) {
        for (int high = 1 << (bits - 64); high < (1 << (bits - 63)); ++high) {
            mpz_set_ui(scale, high);
            mpz_mul_2exp(scale, scale, 63);
            mpz_add_ui(scale, scale, low);
            int i = 0;
            while (i < count && predict(product, scale, input[i], bits) == observed[i])
                ++i;
            if (i == count)
                gmp_printf("%d,%Zx,%d\n", bits, scale, i);
        }
    }
    mpz_clears(product, scale, NULL);
    return 0;
}
