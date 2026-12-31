// Native x86-64 reference for FSCALE when the result is outside binary80.
// With DE masked, all other exceptions unmasked, FXSAVE can observe the
// register and pending exception together without entering a signal handler.
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define J (UINT64_C(1) << 63)
typedef struct { uint64_t m, se; } Ext;
typedef struct { unsigned char data[512]; } __attribute__((aligned(16))) Image;

int main(void) {
    const Ext inputs[] = {
        {1,0}, {J,1}, {J,16383}, {J,16384}, {J,32766}, {UINT64_MAX,32766}, {J+1,0xbfff}
    };
    puts("significand,sign_exponent,rounding,first_scale,result_m,result_se,status");
    for (unsigned j = 0; j < sizeof(inputs)/sizeof(*inputs); ++j) {
        Ext x = inputs[j];
        unsigned sign = x.se & 0x8000;
        int base = x.se & 0x7fff;
        int shift = __builtin_clzll(x.m);
        int exponent = (base ? base : 1) - shift;
        for (unsigned rc = 0; rc < 4; ++rc) {
            uint16_t cw = 0x342 | rc << 10;
            int previous = -1;
            for (int n = -70000; n <= 70000; ++n) {
                Image fx;
                __asm__ volatile(
                    "fninit; fldcw %1; fildl %2; fldt %3; fscale; fxsave64 %0; fninit"
                    : "=m"(fx) : "m"(cw), "m"(n), "m"(x) : "st", "st(1)", "memory");
                uint16_t sw, se;
                uint64_t m;
                memcpy(&sw, fx.data+2, 2);
                memcpy(&m, fx.data+32, 8);
                memcpy(&se, fx.data+40, 2);
                unsigned flags = 0x3000 | (base ? 0 : 2);
                int e = exponent + n;
                uint64_t value = x.m << shift;
                if (e < 1) {
                    flags |= 0x8090;
                    e += 24576;
                    if (e < 1) {
                        flags |= 0x20;
                        value = 0;
                        e = 0;
                    }
                } else if (e >= 32767) {
                    flags |= 0x8088;
                    e -= 24576;
                    if (e >= 32767) {
                        flags |= 0x220;
                        value = J;
                        e = 32767;
                    }
                }
                if (previous != sw || flags != sw || m != value || se != (sign | e))
                    printf("%016" PRIx64 ",%04" PRIx64 ",%u,%d,%016" PRIx64 ",%04x,%04x\n",
                           x.m, x.se, rc, n, m, se, sw);
                if (flags != sw || m != value || se != (sign | e)) return 1;
                previous = sw;
            }
        }
    }
    return ferror(stdout);
}
