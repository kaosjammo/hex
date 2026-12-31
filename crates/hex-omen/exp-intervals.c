// Search binary80 arguments in [1/2,1) that distinguish the two ends
// of the fitted interval for the last numerator coefficient. The output
// is a list of input significands. No native outputs enter this filter.
#include <stdint.h>
#include <stdio.h>

typedef __uint128_t wide;
#define SIG(high, low) (((wide)(high) << 64) | UINT64_C(low))

static wide nearest(wide x, int shift) {
    wide a = x >> shift;
    wide half = (wide)1 << (shift - 1);
    wide rem = x & ((half << 1) - 1);
    return a + (rem > half || (rem == half && (a & 1)));
}

// A Horner step in normalised 68-bit significands. The exponents of
// the two inputs add to the exponent of the base minus gap. None of
// these three additions can change the exponent of its base.
static wide step(wide a, wide z, wide base, int gap) {
    wide low = (wide)(uint64_t)a * (uint64_t)z;
    wide high = (a >> 64) * z + (z >> 64) * (uint64_t)a + (low >> 64);
    int carry = high >= ((wide)1 << 71);
    // Preserve a sticky bit for the discarded low 64 bits.
    wide product = nearest((high << 1) | ((uint64_t)low != 0), 4 + carry);
    return nearest((base << (gap - carry)) + product, gap - carry);
}

static void check(uint64_t m) {
    const wide k0 = SIG(0xe, 0xbed907fcbb85b9d8);
    const wide k1 = SIG(0xe, 0x87d6bda437afe244);
    const wide k2 = SIG(0x9, 0xbe60d47a553a74bd);
    wide lo = SIG(0xc, 0xa971a0ec1c94135f);
    wide hi = SIG(0xc, 0xa971a0ec1c941464);
    wide square = (wide)m * m;
    int carry = square >> 127;
    wide z = nearest(square, 59 + carry);
    lo = step(lo, z, k2, 14 - carry);
    hi = step(hi, z, k2, 14 - carry);
    if (lo == hi) return;
    lo = step(lo, z, k1, 10 - carry);
    hi = step(hi, z, k1, 10 - carry);
    if (lo == hi) return;
    lo = step(lo, z, k0, 8 - carry);
    hi = step(hi, z, k0, 8 - carry);
    if (lo != hi) printf("%016llx\n", (unsigned long long)m);
}

int main(void) {
    for (int j = 1; j <= 8; ++j) {
        uint64_t seed = UINT64_C(0xfedca92103d10) + j;
        for (unsigned i = 0; i < 250000000; ++i) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            check(seed | (UINT64_C(1) << 63));
        }
    }
    return ferror(stdout);
}
