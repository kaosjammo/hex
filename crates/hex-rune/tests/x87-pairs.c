// Differential test of the balanced sums and product back edges.
// FNSAVE exposes even the discarded physical aliases on the reference
// processor. TOP is zero after each expression. Omit reserved bytes,
// selectors and pointers that depend on the executable's layout.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t next(void) {
    static uint64_t state = UINT64_C(0xba3f9b6b786ecb71);
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

static void report(unsigned band, unsigned i, uint64_t result,
                   const unsigned char *image, uint32_t mxcsr) {
    unsigned char row[38];
    memcpy(row, &result, 8);
    for (unsigned j = 0; j < 3; ++j) memcpy(row + 8 + 2*j, image + 4*j, 2);
    memcpy(row + 14, image + 28 + 60, 20);
    memcpy(row + 34, &mxcsr, 4);
    static char block[16 * 76 + 1];
    const char *digits = "0123456789abcdef";
    char *p = block + (i % 16) * 76;
    for (unsigned j = 0; j < sizeof row; ++j) {
        *p++ = digits[row[j] >> 4];
        *p++ = digits[row[j] & 15];
    }
    if (i % 16 == 15) printf("PAIR %u %u %s\n", band, i - 15, block);
}

__attribute__((noinline))
static void probe(unsigned band, unsigned i, uint64_t x, uint64_t y, uint16_t cw) {
    unsigned char image[108];
    uint64_t out, selected;
    uint16_t current;
    const uint64_t alternate = i % 11 == 0 ? y | 1 : y + (UINT64_C(1) << 52);
    const uint16_t initial = 0x027f;
    const double three = 3;
    uint32_t before = 0x1f80 | ((i & 8) ? 0x21 : 0), after, saved;
    unsigned count = 5;
#define SEED "fldcw %[initial]; fld1; fdivl %[three]; fstp %%st(0); "
#define LOAD "fldl %[x]; fldl %[y]; "
#define PRODUCT "fldcw %[cw]; 1: " LOAD "fmulp; fstpl %[out]; "
#define END "dec %[count]; jnz 1b; "
#define RUN(body) __asm__ volatile( \
        "fninit; stmxcsr %[saved]; ldmxcsr %[before]; " body \
        "fnsave %[image]; stmxcsr %[after]; ldmxcsr %[saved]" \
        : [image] "=m"(image), [out] "=&m"(out), [count] "+&r"(count), \
          [x] "+m"(x), [saved] "=&m"(saved), [after] "=m"(after), \
          [selected] "=&m"(selected), [current] "=&m"(current) \
        : [y] "m"(y), [cw] "m"(cw), [initial] "m"(initial), \
          [three] "m"(three), [before] "m"(before), [alternate] "m"(alternate) \
        : "st", "st(1)", "cc", "memory", "eax", "xmm0", "xmm1", "xmm2")
    if (band == 0) {
        RUN("fldcw %[cw]; fnop; " LOAD "faddp; fstpl %[out]; ");
    } else if (band == 1) {
        RUN(SEED "fldcw %[cw]; " LOAD "faddp; fstpl %[out]; ");
    } else if (band == 2) {
        RUN(SEED PRODUCT "movsd %[out], %%xmm0; movsd %%xmm0, %[x]; " END);
    } else if (band == 3) {
        RUN(SEED PRODUCT END);
    } else if (band == 4) {
        // Alternate the precision on every iteration, after setting PE.
        RUN(SEED "1: movl %[count], %%eax; andl $1, %%eax; shll $9, %%eax; "
            "orl $127, %%eax; movw %%ax, %[current]; fldcw %[current]; "
            LOAD "faddp; fstpl %[out]; movsd %[out], %%xmm0; movsd %%xmm0, %[x]; " END);
    } else {
        // A new addend can invalidate an earlier proof, even at the same address.
        RUN("fldcw %[cw]; movsd %[y], %%xmm1; movsd %[alternate], %%xmm2; "
            "1: movapd %%xmm1, %%xmm0; testl $1, %[count]; jz 2f; "
            "movapd %%xmm2, %%xmm0; 2: movsd %%xmm0, %[selected]; "
            "fldl %[x]; fldl %[selected]; faddp; fstpl %[out]; "
            "movsd %[out], %%xmm0; movsd %%xmm0, %[x]; " END);
    }
    report(band, i, out, image, after);
}

int main(void) {
    const uint64_t frac = (UINT64_C(1) << 52) - 1;
    for (unsigned band = 0; band < 6; ++band) {
        for (unsigned i = 0; i < 32768; ++i) {
            uint64_t x = next() & frac, y = next() & frac;
            uint16_t cw = 0x27f;
            if (band < 2) {
                const unsigned start = band ? 998 : 1000;
                const unsigned span = band ? 27 : 32;
                const unsigned shift = band ? 27 : 32;
                const uint64_t mask = UINT64_MAX << shift;
                x = (x & mask) | ((start + next() % span) << 52);
                y = (y & mask) | ((start + next() % span) << 52);
                if (i & 2) cw = band ? 0x7f : 0x37f;
                if (i & 4) y |= UINT64_C(1) << (shift - 1);
                if (i % 7 == 0) x |= UINT64_C(1) << 63;
                if (i % 5 == 0) cw |= (i % 4) << 10;
            } else if (band < 4) {
                x |= (UINT64_C(1023) << 52);
                if (i % 4 == 0) y = UINT64_C(1) << 32;
                if (i % 4 == 1) y = UINT64_C(1) << 51;
                y |= (UINT64_C(1023) << 52);
                if (i % 11 == 0) x = ((767 + next() % 514) << 52) | (x & frac);
                if (i % 13 == 0) y = ((1020 + next() % 7) << 52) | (y & frac);
            } else {
                const unsigned low = band == 4 ? 27 : 32;
                const uint64_t mask = UINT64_MAX << low;
                const uint64_t exp = 1021 + next() % 4;
                const unsigned gap = band == 4 ? 23 + i % 4 : 14 + i % 6;
                x = (exp << 52) | ((i % 7 ? x : frac) & mask);
                y = ((exp - gap) << 52) | (i & 4 ? y & mask : 0);
                if (i % 17 == 0) y |= UINT64_C(1) << 63;
                if (i % 13 == 0) x |= UINT64_C(1) << (low - 1);
                if (i % 5 == 0) cw |= (i % 4) << 10;
            }
            probe(band, i, x, y, cw);
        }
    }
    return ferror(stdout);
}
