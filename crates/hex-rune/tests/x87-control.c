// Sweep every 16-bit control word at one instruction address per operation.
// FXSAVE and FNINIT are non-waiting, even when the operation leaves #MF pending.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint64_t mantissa, exponent; } Ext;
typedef struct { _Alignas(16) unsigned char bytes[512]; } Image;
#define J (UINT64_C(1) << 63)

// Keep the operands relative to RSP in the Win64 build. Allocating an
// aligned image in this frame would make Clang use RBP instead.
__attribute__((noinline)) static uint64_t window(Image *image, unsigned op, uint16_t cw) {
    uint64_t stored;
    // Force masks on for a complete two-load window. Keep the same
    // precision and rounding controls with either clean or sticky PE.
    uint16_t masked = cw | 63;
    uint64_t x = UINT64_C(0x3ff4000000000000) | (cw & 63);
    uint64_t y = ((uint64_t)(1023 - 20 - (cw & 63)) << 52) | (cw >> 8);
    if (cw & 128) y |= J;
    uint32_t scratch;
    __asm__ volatile("fninit; test %6, %6; jz 1f; fldpi; fstps %1; "
                     "1: fldcw %3; fldl %4; fldl %5; faddp; fstpl %2; fxsave64 %0; fninit"
                     : "=m"(*image), "=&m"(scratch), "=m"(stored)
                     : "m"(masked), "m"(x), "m"(y), "r"(op - 5)
                     : "cc", "memory", "st", "st(1)");
    return stored;
}

static void sample(unsigned op, uint16_t cw) {
    const Ext a = {J | (J >> 2) | 1, 0x3fff};
    const Ext b = {J | (J >> 30) | (J >> 40), 0x3fff - 25};
    Image out;
    uint64_t stored = 0;
#define RUN(instruction) __asm__ volatile( \
    "fninit; fldt %[a]; fldt %[b]; fldcw %[cw]; " instruction "; fxsave64 %[out]; fninit" \
    : [out] "=m"(out) : [a] "m"(a), [b] "m"(b), [cw] "m"(cw) : "memory", "st", "st(1)")
    switch (op) {
        case 0: RUN("faddp"); break;
        case 1: RUN("fmulp"); break;
        case 2: RUN("fdivrp"); break;
        case 3: RUN("fsqrt"); break;
        case 4: {
            // Restore sticky exception flags with all exceptions masked.
            // Changing CW can expose a pending exception without doing arithmetic.
            Image prior;
            uint8_t sticky = (cw >> 6) & 63;
            __asm__ volatile("fninit; fldt %2; fxsave64 %1; movb %4, 2(%5); "
                             "fxrstor64 %1; fldcw %3; fxsave64 %0; fninit"
                             : "=m"(out), "=&m"(prior)
                             : "m"(a), "m"(cw), "q"(sticky), "r"(prior.bytes) : "memory", "st");
            break;
        }
        default: {
            stored = window(&out, op, cw);
            break;
        }
    }
#undef RUN
    // Physical registers 7 and 6 include the popped values of the window.
    unsigned char record[33] = {0};
    memcpy(record, out.bytes, 5);
    unsigned top = out.bytes[3] >> 3 & 7;
    memcpy(record + 5, out.bytes + 32 + 16 * ((7 - top) & 7), 10);
    if (op != 4) memcpy(record + 15, out.bytes + 32 + 16 * ((6 - top) & 7), 10);
    memcpy(record + 25, &stored, 8);
    static char line[16 * 66 + 1];
    char *p = line + (cw % 16) * 66;
    const char *hex = "0123456789abcdef";
    for (unsigned j = 0; j < sizeof record; ++j) {
        *p++ = hex[record[j] >> 4];
        *p++ = hex[record[j] & 15];
    }
    if (cw % 16 == 15) printf("CONTROL %u %u %s\n", op, cw - 15u, line);
}

int main(void) {
    for (unsigned op = 0; op < 7; ++op)
        for (unsigned i = 0; i < 65536; ++i) sample(op, i);
    return ferror(stdout);
}
