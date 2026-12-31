// Compare the state immediately after the instruction, before any pending
// exception is delivered. Keep this schedule in sync with transcendental_edges
// and logarithm_reduction in hex-charm.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define J (UINT64_C(1) << 63)
typedef struct { uint64_t m; uint16_t e; } ext;
static const ext edges[] = {
    {0, 0}, {0, 0x8000}, {1, 0}, {J, 1}, {J, 0x3ffe}, {J, 0xbffe},
    {J, 0x3fff}, {J, 0xbfff}, {J, 0x4000}, {J, 0xc000}, {J, 0x7fff}, {J, 0xffff},
    {J | (J >> 1) | 11, 0x7fff}, {J | 1, 0xffff}, {J, 0x7ffe}, {17, 0x4000},
    {J, 0}, {J + 1, 0x8000}, {J - 1, 0}, {0, 0x7fff}, {1, 0xffff}, {J | 1, 0x7fff},
    {J | (J >> 1) | 11, 0xffff}, {UINT64_MAX, 0xffff}, {0, 0x4000}, {1, 0x8000},
    {UINT64_MAX, 0x7ffe}, {UINT64_MAX, 0xfffe},
};

static void sample(unsigned band, unsigned index, ext x, ext y, uint16_t cw) {
    _Alignas(16) unsigned char image[512];
#define CAPTURE(op) __asm__ volatile("fninit; fldcw %1; fldt %2; fldt %3; " op \
    "; fxsave64 %0; fninit" : "=m"(image) : "m"(cw), "m"(y), "m"(x) : "memory", "st", "st(1)")
    if (band == 0) CAPTURE("fpatan");
    else if (band == 1) CAPTURE("fyl2x");
    else CAPTURE("fyl2xp1");
#undef CAPTURE

    // CW, SW, abridged physical tags, ST(0) and ST(1) in logical order.
    // Empty slots have no defined payload. The two loads occupy slots 7 and 6.
    unsigned char record[25] = {0};
    memcpy(record, image, 5);
    memcpy(record + 5, image + 32, 10);
    if (image[4] & 0x40) memcpy(record + 15, image + 48, 10);
    static char row[32 * 50 + 1];
    char *p = row + (index % 32) * 50;
    const char *hex = "0123456789abcdef";
    for (unsigned i = 0; i < sizeof record; ++i) {
        *p++ = hex[record[i] >> 4];
        *p++ = hex[record[i] & 15];
    }
    if (index % 32 == 31) printf("MASK %u %u %s\n", band, index - 31, row);
}

static uint64_t random_word(void) {
    static uint64_t seed = UINT64_C(0x5921d2951c479c53);
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}

int main(void) {
    const unsigned n = sizeof edges / sizeof edges[0];
    for (unsigned op = 0; op < 3; ++op) {
        unsigned index = 0;
        for (unsigned i = 0; i < n; ++i)
            for (unsigned k = 0; k < n; ++k)
                for (unsigned rc = 0; rc < 4; ++rc)
                    for (unsigned masks = 0; masks < 64; ++masks)
                        sample(op, index++, edges[i], edges[k], 0x340 | (rc << 10) | masks);
    }
    const uint16_t pc[] = {0x7f, 0x27f, 0x37f};
    for (unsigned side = 0; side < 2; ++side) {
        uint64_t edge = side ? UINT64_C(0xaaaaaaaaaaaaaaaa) : UINT64_C(0xcccccccccccccccc);
        for (unsigned i = 0; i < 262144; ++i) {
            uint64_t raw = random_word();
            uint64_t offset = i % 3 == 0 ? (raw & 255) - 128 :
                              i % 3 == 1 ? (uint64_t)(int64_t)(int32_t)raw :
                                           (raw >> 5) - (UINT64_C(1) << 58);
            ext x = {edge + offset, side ? 0x3ffe : 0xbffd};
            ext y = {random_word() | J, 0};
            y.e = (0x3fb7 + random_word() % 145) | ((i & 4) << 13);
            sample(3 + side, i, x, y, pc[(i / 8) % 3] | ((i & 3) << 10));
        }
    }
    return ferror(stdout);
}
