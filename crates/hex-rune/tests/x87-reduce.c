// Observe individual partial reductions, quotient bits, both live registers
// and the complete status word before another x87 instruction can change it.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define J (UINT64_C(1) << 63)
typedef struct { uint64_t m, se; } Ext;
typedef struct { unsigned char buf[512]; } __attribute__((aligned(16))) Image;
static const Ext edge[] = {
    {0,0}, {0,0x8000}, {1,0}, {J-1,0}, {J,0}, {J+5,0x8000}, {J,1},
    {UINT64_MAX,32766}, {J,32767}, {J,65535}, {J+1,32767}, {J|J/2,65535},
    {1,1}, {J,16383}, {J,16319}, {J,16320}, {J+1,16383}, {J,0xbfff},
    {J|J/2,16384}, {UINT64_C(0xe000000000000000),16385}, {J,0xc00e},
    {J,0x400d}, {J,0x8001}, {J-1,0x8000}
};
static uint64_t seed = UINT64_C(0xceac863cde631e31);
static uint64_t next(void) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}

static void sample(unsigned op, Ext x, Ext y, uint16_t cw, unsigned char *dest) {
    Image image;
#define RUN(load,insn) __asm__ volatile( \
        "fninit; fldcw %1; " load "fldt %2; " insn "; fxsave64 %0; fninit" \
        : "=m"(image) : "m"(cw), "m"(x), "m"(y) : "memory", "cc", "st", "st(1)")
    switch (op) {
        case 0: RUN("fldt %3; ", "fprem"); break;
        case 1: RUN("fldt %3; ", "fprem1"); break;
        case 2: RUN("fldt %3; ", "fscale"); break;
        case 3: RUN("", "fxtract"); break;
        case 4: RUN("fldt %3; ", "fprem; fprem; fprem"); break;
        default: RUN("fldt %3; ", "fprem1; fprem1; fprem1"); break;
    }
#undef RUN
    memcpy(dest, image.buf, 5);
    memcpy(dest+5, image.buf+32, 10);
    memcpy(dest+15, image.buf+48, 10);
}

int main(void) {
    unsigned char block[16*25];
    char text[sizeof(block)*2+1];
    const char *digits = "0123456789abcdef";
    for (unsigned op=0; op<6; ++op) {
        for (unsigned i=0; i<24576; ++i) {
            unsigned k=i%2048, mode=i/2048, pc=mode%3;
            uint16_t cw=0x7f | ((pc ? pc+1 : 0)<<8) | ((mode/3)<<10);
            Ext x,y;
            if (k < 24*24) {
                x=edge[k/24];
                y=edge[k%24];
            } else {
                x.m=next()|J;
                y.m=next()|J;
                x.se=(uint16_t)next();
                y.se=(uint16_t)next();
                if (k%2) {
                    x.se=16383 + k%197;
                    y.se=16383 | ((k&2)<<14);
                }
            }
            sample(op,x,y,cw,block+25*(i%16));
            if (i%16==15) {
                for (unsigned j=0; j<sizeof(block); ++j) {
                    text[j*2]=digits[block[j]>>4];
                    text[j*2+1]=digits[block[j]&15];
                }
                text[sizeof(text)-1]=0;
                printf("REDUCE %u %u %s\n",op,i-15,text);
            }
        }
    }
    return ferror(stdout);
}
