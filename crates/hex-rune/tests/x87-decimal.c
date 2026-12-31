// Packed decimal conversion. The high byte supplies only the sign. Test
// the native profile even for non-decimal nibbles in the other nine bytes.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { _Alignas(16) unsigned char data[512]; } Image;
static Image before, after;

static void probe(unsigned band, unsigned n) {
    unsigned char in[10], out[10];
    unsigned mode = band ? n >> 9 : n / 15360;
    uint16_t cw = 0x7f | ((mode & 15) << 8);
    if (band == 0) {
        // Vary every byte against three backgrounds and both signs.
        unsigned group = n / 256;
        const unsigned char fill[] = {0, 0x99, 0xff};
        memset(in, fill[group / 20 % 3], 9);
        in[9] = group / 10 % 2 ? 0x80 : 0;
        in[group % 10] = n & 255;
    } else {
        // At 10^18 an extended ulp is 1/16. Traverse both sides of the
        // packed limit, independently masking invalid and precision.
        uint64_t m = UINT64_C(16000000000000000000) - 128 + (n & 255);
        uint16_t se = 16383 + 59 + (n & 256 ? 0x8000 : 0);
        memcpy(in, &m, 8);
        memcpy(in+8, &se, 2);
        if (mode & 16) cw &= ~1u;
        if (mode & 32) cw &= ~32u;
    }
    memset(out, 0x5a, sizeof out);
#define TEST(load) __asm__ volatile("fninit; fldcw %[cw]; " load " %[in]; fxsave64 %[before]; " \
        "fbstp %[out]; fxsave64 %[after]; fninit" \
        : [out] "=m"(out), [before] "=m"(before), [after] "=m"(after) \
        : [cw] "m"(cw), [in] "m"(in) : "st", "memory")
    if (band) TEST("fldt");
    else TEST("fbld");
#undef TEST
    unsigned char record[30];
    memcpy(record, before.data, 5);
    memcpy(record+5, before.data+32, 10);
    memcpy(record+15, after.data, 5);
    memcpy(record+20, out, 10);
    char hex[61];
    const char *digits = "0123456789abcdef";
    for (unsigned i = 0; i < sizeof record; ++i) {
        hex[2*i] = digits[record[i] >> 4];
        hex[2*i+1] = digits[record[i] & 15];
    }
    hex[60] = 0;
    printf("DECIMAL %u %u %s\n", band, n, hex);
}

int main(void) {
    for (unsigned i = 0; i < 245760; ++i) probe(0, i);
    for (unsigned i = 0; i < 32768; ++i) probe(1, i);
    return ferror(stdout);
}
