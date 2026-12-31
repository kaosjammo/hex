// Capture the physical aliases and condition codes after crossing the
// x87/MMX boundary. Initialise all eight slots before emptying any of them.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void probe(unsigned n) {
    uint64_t x = UINT64_C(0x3ff4000000000000) + n;
    uint64_t y = UINT64_C(0xb34cf091e6986da2) * n;
    unsigned char env[108];
    uint64_t lane[2], out;
    unsigned depth = n & 7;
#define SAVE(body) __asm__ volatile( \
        "fninit; fldl %[x]; fldz; fld1; fldz; fld1; fldz; fld1; fldz; " \
        "testl %[depth], %[depth]; jz 2f; " \
        "1: fstp %%st(0); decl %[depth]; jnz 1b; 2: fchs; fxam; " \
        "movq %[y], %%xmm1; pcmpeqd %%xmm2, %%xmm2; " body \
        "movdqu %%xmm2, %[lane]; fnsave %[env]" \
        : [env] "=m"(env), [lane] "=m"(lane), [out] "=&m"(out), [depth] "+&r"(depth) \
        : [x] "m"(x), [y] "m"(y) \
        : "rax", "memory", "cc", "st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", \
          "st(6)", "st(7)", "xmm1", "xmm2", "mm6", "mm7")
    switch (n < 4096 ? n >> 3 & 3 : 4 + ((n - 4096) >> 3) % 12) {
    case 0:
        SAVE("movq %%xmm1, %[out]; emms; ");
        break;
    case 1:
        SAVE("movq2dq %%mm7, %%xmm2; movq %%mm6, %[out]; ");
        break;
    case 2:
        SAVE("movdq2q %%xmm1, %%mm6; movq %%mm6, %%mm7; movq %%mm7, %[out]; ");
        break;
    case 3:
        SAVE("movd %[y], %%mm6; movq %%mm6, %[out]; movq %[y], %%mm7; "
             "movq2dq %%mm7, %%xmm2; emms; ");
        break;
    // Begin with either a sparse x87 stack or a new MMX value. Observe
    // the overwritten exponent as well as the final packed integer.
#define PACKED(op) SAVE("movq %[y], %%mm6; " op "; movq %%mm6, %[out]; ")
    case 4: PACKED("paddsw %%mm7, %%mm6; psubusb %[x], %%mm6"); break;
    case 5: PACKED("pmaddwd %[x], %%mm6; packssdw %%mm7, %%mm6"); break;
    case 6: PACKED("punpcklbw %[x], %%mm6; punpckhwd %%mm7, %%mm6"); break;
    case 7: PACKED("pshufw $27, %%mm6, %%mm6; pavgw %%mm7, %%mm6"); break;
    case 8: PACKED("psllw $3, %%mm6; psrad $7, %%mm6; psrlq $2, %%mm6"); break;
    case 9: PACKED("pmulhw %%mm7, %%mm6; pmulhuw %[x], %%mm6"); break;
    case 10: PACKED("pcmpgtb %%mm7, %%mm6; pandn %[x], %%mm6"); break;
    case 11: PACKED("pinsrw $7, %[x], %%mm6; paddq %%mm7, %%mm6"); break;
    case 12: PACKED("pmuludq %%mm6, %%mm6; psadbw %[x], %%mm6"); break;
    case 13: SAVE("pmovmskb %%mm7, %%eax; movq %%rax, %[out]; "); break;
    case 14: SAVE("pextrw $6, %%mm7, %%eax; movq %%rax, %[out]; "); break;
    default: SAVE("paddb %[y], %%mm7; movq %%mm7, %[out]; emms; "); break;
#undef PACKED
    }
    // TOP must be zero after the transition. Ignore reserved fields and
    // platform-specific addresses and selectors in the saved environment.
    unsigned char record[110];
    for (unsigned j = 0; j < 3; ++j) memcpy(record + 2*j, env + 4*j, 2);
    memcpy(record + 6, env + 28, 80);
    memcpy(record + 86, lane, 16);
    memcpy(record + 102, &out, 8);
    const char *digits = "0123456789abcdef";
    char hex[221];
    for (unsigned j = 0; j < sizeof record; ++j) {
        hex[2*j] = digits[record[j] >> 4];
        hex[2*j+1] = digits[record[j] & 15];
    }
    hex[220] = 0;
    printf("MMX %u %s\n", n, hex);
}

int main(void) {
    for (unsigned n = 0; n < 16384; ++n) probe(n);
    return ferror(stdout);
}
