// Sample the state after a single instruction, including pending exceptions
// and the physical tag bitmap. Seed all four condition bits independently.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define J (UINT64_C(1) << 63)
typedef struct { uint64_t m, se; } Ext;
typedef struct { uint8_t buf[512]; } __attribute__((aligned(16))) Image;
static const Ext values[] = {
    {1,0}, {3,0x8000}, {J-1,0}, {J,0}, {J+1,1}, {J,0x8001}, {J+3,16383},
    {J,0xbfff}, {UINT64_MAX,32766}, {J+7,65534}, {0,0}, {0,0x8000},
    {J,32767}, {J,65535}, {J+1,32767}, {1,1}
};

// Use input-specific scale factors one step either side of the limits
// for a normal exponent and for an exponent adjusted by 24,576.
static Ext factor(unsigned k, Ext x) {
    int exp = x.se & 32767;
    if (!exp) exp = 1 - (x.m ? __builtin_clzll(x.m) : 0);
    int n = k < 12 ? (int[]){1,32767,1-24576,32767+24576}[k/3] - exp + (int)(k%3) - 1
                   : (int[]){65537,-65537,0,-1}[k-12];
    if (!n) return (Ext){0,0};
    unsigned magnitude = n < 0 ? -n : n;
    unsigned shift = __builtin_clzll(magnitude);
    return (Ext){(uint64_t)magnitude << shift, (16446-shift) | (n < 0 ? 32768 : 0)};
}

static void sample(unsigned op, unsigned i, uint8_t *dest) {
    unsigned k = (i >> 4) & 15, top = i & 7;
    Ext x = values[i & 15], y = op == 2 ? factor(k,x) : values[k];
    if (op < 2 && k == 11) y = (Ext){J | (J >> 1), 32767};
    unsigned mode = i >> 8;
    uint16_t cw = 0x40 | (mode & 63) | ((mode >> 6 & 3) << 10)
                | ((unsigned[]){0,2,3})[mode >> 8] << 8;
    uint16_t sw = (top << 11) | ((k & 7) << 8) | ((k & 8) << 11);
    Image input = {0}, saved, output;
    memcpy(input.buf, &cw, 2);
    memcpy(input.buf+2, &sw, 2);
    input.buf[4] = (1u << top) | (1u << ((top+1)&7));
    if (op < 2 && k == 15 && (i & 1)) input.buf[4] = 0;
    input.buf[24] = 0x80;
    input.buf[25] = 0x1f;
    memcpy(input.buf+32, &x, 10);
    memcpy(input.buf+48, &y, 10);
#define RUN(opcode) __asm__ volatile( \
    "fxsave64 %0; fxrstor64 %2; " opcode "; fxsave64 %1; fxrstor64 %0" \
    : "=&m"(saved), "=m"(output) : "m"(input) : "cc", "memory")
    switch (op) {
        case 0: RUN("fprem"); break;
        case 1: RUN("fprem1"); break;
        case 2: RUN("fscale"); break;
        default: RUN("fxtract"); break;
    }
#undef RUN
    memcpy(dest, output.buf, 5);
    for (unsigned j = 0; j < 3; ++j)
        memcpy(dest + 5 + j*10, output.buf + 32 + 16*j, 10);
}

int main(void) {
    const char *digits = "0123456789abcdef";
    uint8_t block[16*35];
    char text[2*sizeof(block)+1];
    for (unsigned op = 0; op < 4; ++op) {
        for (unsigned base = 0; base < 196608; base += 16) {
            for (unsigned j = 0; j < 16; ++j) sample(op, base+j, block+35*j);
            for (unsigned i = 0; i < sizeof(block); ++i) {
                text[2*i] = digits[block[i] >> 4];
                text[2*i+1] = digits[block[i] & 15];
            }
            text[sizeof(text)-1] = 0;
            printf("RANGE %u %u %s\n", op, base, text);
        }
    }
    return ferror(stdout);
}
