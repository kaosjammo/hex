// Masked scalar reductions with observable intermediate vectors.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t value(unsigned x) {
    static const uint32_t edge[] = {
        0,          1,          0x007fffff, 0x00800000, 0x2fffffff, 0x30000000, 0x30000001, 0x3f7fffff,
        0x3f800000, 0x3f800001, 0x4fffffff, 0x50000000, 0x7f7fffff, 0x7f800000, 0x7f800011, 0x7fc00555};
    return edge[x & 15] | ((x & 16) << 27);
}
static void probe(unsigned form, unsigned mode, unsigned i, unsigned char *dst) {
    uint32_t a[] = {0x3f9e2234, 0xb8beaa2d, 0x7f90000c, 0xfedcba98};
    uint32_t b[] = {0x46182afe, 0x12345678, 0xfaceabcd, 0x01234567};
    uint32_t c = 0x3e800000;
    uint32_t *src[] = {a, a + 1, b, &c};
    if (i < 128)
        *src[i >> 5] = value(i);
    else if (i < 640) {
        for (unsigned j = 0; j < 4; j++)
            *src[j] = value((i * (2 * j + 1) ^ (i >> (j + 1))) + 3 * j);
    } else {
        uint32_t seed = i;
        for (unsigned j = 0; j < 4; j++) {
            seed = 1664525u * seed + 1013904223u;
            *src[j] = (seed & 0x9fffffff) + 0x30000000;
        }
    }
    uint32_t mx = 0x1f84 | ((mode & 3) << 13) | ((mode & 4) << 4) | ((mode & 8) << 12);
    uint32_t reset = 0x1f80, flags, result[12];
    uint16_t status;
    unsigned char carry;
    uint64_t top;
#ifdef WIDE_REDUCTIONS
#define FORMS 24
#define PREPARE "movaps %%xmm2,%%xmm1; shufps $85,%%xmm1,%%xmm1; "
#else
#define FORMS 2
#define PREPARE ""
#endif
#define RUN(BODY)                                                                                       \
    __asm__ volatile("fninit; fld1; ldmxcsr %[mx]; movdqu %[a],%%xmm2; movdqu %[b],%%xmm3; movd "       \
                     "%[c],%%xmm0; " PREPARE "stc; " BODY                                               \
                     "movdqu %%xmm4,%[x]; movdqu %%xmm5,%[y]; movdqu %%xmm6,%[z]; setc %[cf]; "         \
                     "stmxcsr %[flags]; fnstsw %[status]; fstpl %[top]; fninit; ldmxcsr %[reset]"       \
                     : [x] "=m"(*(uint32_t (*)[4])(result)), [y] "=m"(*(uint32_t (*)[4])(result + 4)),  \
                       [z] "=m"(*(uint32_t (*)[4])(result + 8)), [cf] "=qm"(carry),                     \
                       [flags] "=m"(flags), [status] "=m"(status), [top] "=m"(top)                      \
                     : [a] "m"(a), [b] "m"(b), [c] "m"(c), [mx] "m"(mx), [reset] "m"(reset)             \
                     : "memory", "cc", "st", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6")
#ifdef WIDE_REDUCTIONS
    // The first component of xmm1 duplicates the second component of xmm2.
    // Keep the original lane available for an independent shuffle as well.
    switch (form) {
    case 0:
        RUN("movaps %%xmm3,%%xmm4; mulss %%xmm4,%%xmm4; movaps %%xmm0,%%xmm5; mulss %%xmm1,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; addss %%xmm3,%%xmm6; "
            "subss %%xmm4,%%xmm6; addss %%xmm3,%%xmm5; subss %%xmm5,%%xmm5; addss %%xmm0,%%xmm5; ");
        break;
    case 1:
        RUN("movaps %%xmm0,%%xmm4; mulss %%xmm0,%%xmm4; movaps %%xmm3,%%xmm5; mulss %%xmm3,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; subss %%xmm0,%%xmm6; addss %%xmm2,%%xmm5; addss "
            "%%xmm4,%%xmm6; subss %%xmm4,%%xmm5; subss %%xmm0,%%xmm5; subss %%xmm0,%%xmm5; ");
        break;
    case 2:
        RUN("movaps %%xmm2,%%xmm4; mulss %%xmm1,%%xmm4; movaps %%xmm0,%%xmm5; mulss %%xmm0,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; addss %%xmm0,%%xmm5; "
            "addss %%xmm1,%%xmm5; addss %%xmm0,%%xmm6; subss %%xmm4,%%xmm4; subss %%xmm3,%%xmm4; ");
        break;
    case 3:
        RUN("movaps %%xmm3,%%xmm4; mulss %%xmm3,%%xmm4; movaps %%xmm2,%%xmm5; mulss %%xmm0,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; addss %%xmm4,%%xmm6; addss %%xmm6,%%xmm6; addss "
            "%%xmm3,%%xmm6; subss %%xmm4,%%xmm6; subss %%xmm4,%%xmm4; subss %%xmm2,%%xmm6; ");
        break;
    case 4:
        RUN("movaps %%xmm2,%%xmm4; mulss %%xmm4,%%xmm4; movaps %%xmm3,%%xmm5; mulss %%xmm3,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; subss %%xmm6,%%xmm5; "
            "subss %%xmm0,%%xmm6; subss %%xmm1,%%xmm5; addss %%xmm3,%%xmm6; addss %%xmm0,%%xmm5; ");
        break;
    case 5:
        RUN("movaps %%xmm1,%%xmm4; mulss %%xmm1,%%xmm4; movaps %%xmm2,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; addss %%xmm6,%%xmm4; addss %%xmm5,%%xmm5; subss "
            "%%xmm3,%%xmm4; subss %%xmm5,%%xmm4; subss %%xmm0,%%xmm5; addss %%xmm2,%%xmm6; ");
        break;
    case 6:
        RUN("movaps %%xmm3,%%xmm4; mulss %%xmm1,%%xmm4; movaps %%xmm0,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; addss %%xmm3,%%xmm4; "
            "addss %%xmm6,%%xmm4; addss %%xmm6,%%xmm5; addss %%xmm4,%%xmm6; subss %%xmm6,%%xmm4; ");
        break;
    case 7:
        RUN("movaps %%xmm1,%%xmm4; mulss %%xmm1,%%xmm4; movaps %%xmm3,%%xmm5; mulss %%xmm3,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; subss %%xmm1,%%xmm6; subss %%xmm1,%%xmm6; subss "
            "%%xmm3,%%xmm5; addss %%xmm4,%%xmm4; addss %%xmm2,%%xmm4; subss %%xmm6,%%xmm5; ");
        break;
    case 8:
        RUN("movaps %%xmm0,%%xmm4; mulss %%xmm4,%%xmm4; movaps %%xmm2,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; addss %%xmm4,%%xmm5; "
            "subss %%xmm3,%%xmm4; subss %%xmm3,%%xmm5; subss %%xmm1,%%xmm6; addss %%xmm1,%%xmm5; ");
        break;
    case 9:
        RUN("movaps %%xmm0,%%xmm4; mulss %%xmm0,%%xmm4; movaps %%xmm3,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; subss %%xmm1,%%xmm4; subss %%xmm6,%%xmm5; addss "
            "%%xmm3,%%xmm5; addss %%xmm0,%%xmm4; subss %%xmm3,%%xmm5; subss %%xmm4,%%xmm4; ");
        break;
    case 10:
        RUN("movaps %%xmm1,%%xmm4; mulss %%xmm3,%%xmm4; movaps %%xmm0,%%xmm5; mulss %%xmm0,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; addss %%xmm1,%%xmm4; "
            "subss %%xmm0,%%xmm6; subss %%xmm4,%%xmm5; addss %%xmm2,%%xmm4; addss %%xmm0,%%xmm6; ");
        break;
    case 11:
        RUN("movaps %%xmm3,%%xmm4; mulss %%xmm3,%%xmm4; movaps %%xmm0,%%xmm5; mulss %%xmm0,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; subss %%xmm6,%%xmm4; addss %%xmm0,%%xmm5; subss "
            "%%xmm0,%%xmm4; subss %%xmm6,%%xmm4; addss %%xmm5,%%xmm6; subss %%xmm2,%%xmm5; ");
        break;
    case 12:
        RUN("movaps %%xmm0,%%xmm4; mulss %%xmm4,%%xmm4; movaps %%xmm3,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; subss %%xmm3,%%xmm6; "
            "addss %%xmm4,%%xmm4; addss %%xmm3,%%xmm6; addss %%xmm1,%%xmm4; subss %%xmm0,%%xmm4; ");
        break;
    case 13:
        RUN("movaps %%xmm0,%%xmm4; mulss %%xmm0,%%xmm4; movaps %%xmm3,%%xmm5; mulss %%xmm3,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; subss %%xmm6,%%xmm4; subss %%xmm1,%%xmm6; subss "
            "%%xmm0,%%xmm4; subss %%xmm6,%%xmm5; subss %%xmm1,%%xmm4; subss %%xmm6,%%xmm4; ");
        break;
    case 14:
        RUN("movaps %%xmm0,%%xmm4; mulss %%xmm3,%%xmm4; movaps %%xmm2,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; subss %%xmm5,%%xmm4; "
            "subss %%xmm0,%%xmm5; addss %%xmm6,%%xmm6; addss %%xmm3,%%xmm6; subss %%xmm4,%%xmm5; ");
        break;
    case 15:
        RUN("movaps %%xmm2,%%xmm4; mulss %%xmm2,%%xmm4; movaps %%xmm3,%%xmm5; mulss %%xmm1,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; addss %%xmm6,%%xmm5; subss %%xmm3,%%xmm4; subss "
            "%%xmm6,%%xmm5; addss %%xmm3,%%xmm5; subss %%xmm5,%%xmm5; subss %%xmm0,%%xmm6; ");
        break;
    case 16:
        RUN("movaps %%xmm0,%%xmm4; mulss %%xmm4,%%xmm4; movaps %%xmm2,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; subss %%xmm4,%%xmm6; "
            "subss %%xmm1,%%xmm6; subss %%xmm5,%%xmm4; subss %%xmm5,%%xmm6; subss %%xmm3,%%xmm4; ");
        break;
    case 17:
        RUN("movaps %%xmm3,%%xmm4; mulss %%xmm3,%%xmm4; movaps %%xmm1,%%xmm5; mulss %%xmm1,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; addss %%xmm3,%%xmm4; addss %%xmm6,%%xmm5; addss "
            "%%xmm3,%%xmm6; subss %%xmm1,%%xmm6; addss %%xmm1,%%xmm4; subss %%xmm6,%%xmm6; ");
        break;
    case 18:
        RUN("movaps %%xmm2,%%xmm4; mulss %%xmm1,%%xmm4; movaps %%xmm0,%%xmm5; mulss %%xmm3,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; subss %%xmm6,%%xmm4; "
            "subss %%xmm6,%%xmm5; addss %%xmm1,%%xmm6; addss %%xmm2,%%xmm4; subss %%xmm2,%%xmm6; ");
        break;
    case 19:
        RUN("movaps %%xmm1,%%xmm4; mulss %%xmm1,%%xmm4; movaps %%xmm2,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; addss %%xmm0,%%xmm6; addss %%xmm4,%%xmm5; addss "
            "%%xmm0,%%xmm5; subss %%xmm2,%%xmm4; addss %%xmm2,%%xmm4; subss %%xmm1,%%xmm6; ");
        break;
    case 20:
        RUN("movaps %%xmm0,%%xmm4; mulss %%xmm4,%%xmm4; movaps %%xmm2,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; addss %%xmm2,%%xmm5; "
            "subss %%xmm6,%%xmm5; addss %%xmm3,%%xmm4; addss %%xmm2,%%xmm4; subss %%xmm0,%%xmm5; ");
        break;
    case 21:
        RUN("movaps %%xmm1,%%xmm4; mulss %%xmm1,%%xmm4; movaps %%xmm2,%%xmm5; mulss %%xmm0,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; subss %%xmm5,%%xmm6; subss %%xmm0,%%xmm4; addss "
            "%%xmm5,%%xmm4; addss %%xmm1,%%xmm4; subss %%xmm1,%%xmm4; subss %%xmm3,%%xmm5; ");
        break;
    case 22:
        RUN("movaps %%xmm0,%%xmm4; mulss %%xmm3,%%xmm4; movaps %%xmm2,%%xmm5; mulss %%xmm2,%%xmm5; "
            "movaps %%xmm2,%%xmm6; shufps $85,%%xmm2,%%xmm6; mulss %%xmm6,%%xmm6; addss %%xmm1,%%xmm4; "
            "addss %%xmm5,%%xmm6; subss %%xmm2,%%xmm6; subss %%xmm2,%%xmm4; subss %%xmm3,%%xmm6; ");
        break;
    case 23:
        RUN("movaps %%xmm2,%%xmm4; mulss %%xmm2,%%xmm4; movaps %%xmm0,%%xmm5; mulss %%xmm0,%%xmm5; "
            "movaps %%xmm4,%%xmm6; subss %%xmm5,%%xmm6; addss %%xmm2,%%xmm5; subss %%xmm0,%%xmm6; subss "
            "%%xmm0,%%xmm4; addss %%xmm6,%%xmm6; subss %%xmm5,%%xmm5; addss %%xmm5,%%xmm6; ");
        break;
    }
#else
    if (form == 0) {
        RUN("movaps %%xmm2,%%xmm4; mulss %%xmm2,%%xmm4; movaps %%xmm3,%%xmm5; mulss %%xmm3,%%xmm5; "
            "movaps %%xmm2,%%xmm6; addss %%xmm4,%%xmm5; shufps $85,%%xmm2,%%xmm6; "
            "mulss %%xmm6,%%xmm6; addss %%xmm5,%%xmm6; addss %%xmm0,%%xmm6; ");
    } else {
        RUN("movaps %%xmm2,%%xmm4; mulss %%xmm3,%%xmm4; movaps %%xmm3,%%xmm5; mulss %%xmm0,%%xmm5; "
            "subss %%xmm4,%%xmm5; movaps %%xmm5,%%xmm6; subss %%xmm6,%%xmm6; addss %%xmm5,%%xmm5; ");
    }
#endif
    memcpy(dst, result, 48);
    memcpy(dst + 48, &flags, 4);
    memcpy(dst + 52, &status, 2);
    memcpy(dst + 54, &top, 8);
    dst[62] = carry;
}
int main(void) {
    const char *hex = "0123456789abcdef";
    for (unsigned f = 0; f < FORMS; f++)
        for (unsigned m = 0; m < 16; m++)
            for (unsigned i = 0; i < 1024; i += 8) {
                unsigned char record[8 * 63];
                char out[2 * sizeof record + 1];
                for (unsigned j = 0; j < 8; j++)
                    probe(f, m, i + j, record + j * 63);
                for (unsigned j = 0; j < sizeof record; j++) {
                    out[j * 2] = hex[record[j] >> 4];
                    out[j * 2 + 1] = hex[record[j] & 15];
                }
                out[sizeof out - 1] = 0;
                printf("DOTS %u %u %u %s\n", f, m, i, out);
            }
    return ferror(stdout);
}
