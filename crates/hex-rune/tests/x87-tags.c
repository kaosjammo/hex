// Compare both legacy environment sizes after editing the physical tags.
// Check all non-tag bytes too, including the logical payloads of empty slots.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint16_t w[54]; } Image;

static void sample(unsigned kind, const Image *seed, const Image *input, Image *out) {
#define RUN(body) __asm__ volatile( \
    "fninit; " body "; fnsave %[out]" : [out] "=m"(*out) \
    : [base] "m"(*seed), [in] "m"(*input) : "memory", \
      "st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", "st(6)", "st(7)")
    switch (kind) {
    case 0: RUN("frstor %[in]"); break;
    case 1: RUN(".byte 0x66; frstor %[in]"); break;
    case 2: RUN("frstor %[base]; fldenv %[in]"); break;
    default: RUN("frstor %[base]; .byte 0x66; fldenv %[in]"); break;
    }
#undef RUN
}

int main(void) {
    const char *digits = "0123456789abcdef";
    const uint64_t m[] = {0, UINT64_C(1)<<63, 1, UINT64_C(1)<<63, UINT64_MAX,
                          77, 0, UINT64_C(0xabcdef0123456789)};
    const uint16_t se[] = {0, 0x3fff, 0x8000, 0, 0xffff, 0x4000, 0x8000, 0x8002};
    Image seed = {{0x37f, 0, 0x2800, 0, 0xffff}};
    for (unsigned i = 0; i < 8; ++i) {
        memcpy(seed.w+14+5*i, m+i, 8);
        seed.w[18+5*i] = se[i];
    }
    for (unsigned kind = 0; kind < 4; ++kind) {
        unsigned step = kind & 1 ? 1 : 2;
        for (unsigned top = 0; top < 8; ++top) {
            Image input = {{0}}, out, control;
            input.w[0] = (uint16_t)(0xc07f | (top << 8));
            input.w[step] = (uint16_t)(0xc7bd | (top << 11));
            input.w[3*step] = 0x5678;
            input.w[4*step] = 0x1234;
            input.w[5*step] = 0xabcd;
            input.w[6*step] = 0x4321;
            if (step == 2) {
                input.w[7] = 0x1357;
                input.w[9] = 0xbeef;
                input.w[11] = 0x2468;
            }
            memcpy(input.w + 7*step, seed.w+14, 80);
            sample(kind, &seed, &input, &control);
            char line[217 + 4*256];
            for (unsigned base = 0; base < 65536; base += 256) {
                unsigned pos = 0;
                for (unsigned j = 0; j < 108; ++j) {
                    uint8_t byte = ((const uint8_t *)&control)[j];
                    line[pos++] = digits[byte >> 4];
                    line[pos++] = digits[byte & 15];
                }
                for (unsigned j = 0; j < 256; ++j) {
                    input.w[2*step] = (uint16_t)(base+j);
                    sample(kind, &seed, &input, &out);
                    for (int k = 12; k >= 0; k -= 4)
                        line[pos++] = digits[(out.w[4] >> k) & 15];
                    out.w[4] = control.w[4];
                    if (memcmp(&out, &control, sizeof out)) return 2;
                }
                line[pos] = 0;
                printf("TAGS %u %u %u %s\n", kind, top, base, line);
            }
        }
    }
    return ferror(stdout) != 0;
}
