// Each form receives every possible 16-bit CW, SW, tag field and opcode
// input in a different permutation. These are paired sweeps, not a Cartesian
// product. Seed live state first to expose fields retained by narrow restores.
// Save the caller's floating-point state around each case, including XMMs.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef struct {
    _Alignas(16) uint8_t b[512];
} Image;
static Image saved, src, seed, wide, narrow, env, after, out, flags;
static void put(Image *p, unsigned index, uint64_t x, unsigned n) { memcpy(p->b + index, &x, n); }
static void probe(unsigned form, unsigned which) {
    memset(&src, 0xa7, sizeof src);
    unsigned cw = (which * 28913 + 79) & 65535;
    unsigned sw = (which * 47963 + 11) & 65535;
    unsigned tw = (which * 941 + 32) & 65535;
    unsigned op = (which * 877 + 153) & 65535;
    unsigned st = form % 2 ? 4 : 2;
    if (form < 4) {
        put(&src, 0, cw, 2);
        put(&src, st, sw, 2);
        put(&src, 2 * st, tw, 2);
        put(&src, 3 * st, 0x9abcdef0 + which, st);
        put(&src, 4 * st, 0xeded + which, 2);
        put(&src, 5 * st, 0x78563412 + which, st);
        put(&src, 6 * st, 0xedc2 - which, 2);
        if (st == 4)
            put(&src, 18, op, 2);
    } else {
        put(&src, 0, cw, 2);
        put(&src, 2, sw, 2);
        put(&src, 4, tw, 2);
        put(&src, 6, op, 2);
        put(&src, 8, 0xff3391bc91357900ull + which, 8);
        put(&src, 16, 0x12340bfb01234567ull + which, 8);
        put(&src, 24, 0x1f80, 4);
    }
    // Force both overflow outcomes before reading SW. SAHF replaces
    // five flags and leaves OF intact. FNCLEX must preserve integer flags.
    unsigned add = which & 1 ? 127 : 255;
#define RUN(load)                                                                                        \
    __asm__ volatile("fxsave64 %[saved]; fninit; frstor %[seed]; " load " %[src]; "                      \
                     "movabs $0x76543210abcedf00,%%rax; addb $1,%b[add]; "                               \
                     "fnstcw 1(%[buf]); fnstsw 3(%[buf]); fnstsw %%ax; "                                 \
                     "movq %%rax,5(%[buf]); setc 13(%[buf]); seto 14(%[buf]); "                          \
                     "sahf; lahf; movb %%ah,15(%[buf]); seto 16(%[buf]); "                               \
                     "fxsave64 %[wide]; fxsave %[narrow]; "                                              \
                     "fnclex; lahf; movb %%ah,17(%[buf]); seto 18(%[buf]); fnstsw 19(%[buf]); "          \
                     "fnstenv %[env]; fxsave64 %[after]; "                                               \
                     "fnsave %[out]; fxrstor64 %[saved]"                                                 \
                     : [add] "+&q"(add), [saved] "=m"(saved), [wide] "=m"(wide), [narrow] "=m"(narrow),  \
                       [env] "=m"(env), [after] "=m"(after), [out] "=m"(out)                             \
                     : [buf] "D"(flags.b), [src] "m"(src), [seed] "m"(seed)                              \
                     : "memory", "cc", "rax")
    switch (form) {
    case 0:
        RUN("data16 fldenv");
        break;
    case 1:
        RUN("fldenv");
        break;
    case 2:
        RUN("data16 frstor");
        break;
    case 3:
        RUN("frstor");
        break;
    case 4:
        RUN("fxrstor");
        break;
    default:
        RUN("fxrstor64");
        break;
    }
#undef RUN
    const char *digits = "0123456789abcdef";
    char line[459];
    unsigned n = 0;
    Image *parts[] = {&wide, &narrow, &env, &after, &out, &flags};
    int size[] = {24, 24, 28, 24, 108, 21};
    for (unsigned k = 0; k < 6; k++)
        for (int i = 0; i < size[k]; i++) {
            uint8_t b = parts[k]->b[i];
            line[n++] = digits[b >> 4];
            line[n++] = digits[b & 15];
        }
    line[n] = 0;
    printf("ENVIRONMENT %u %u %s\n", form, which, line);
}
int main(void) {
    memset(&seed, 0x3d, sizeof seed);
    put(&seed, 0, 0x37f, 2);
    put(&seed, 4, 0x7300, 2);
    put(&seed, 8, 0x1234, 2);
    put(&seed, 18, 0x0654, 2);
    for (unsigned f = 0; f < 6; f++)
        for (unsigned i = 0; i < 65536; i++)
            probe(f, i);
    return ferror(stdout);
}
