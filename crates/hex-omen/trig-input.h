// Input schedule shared by the trigonometric probes. Matches check_trig
// in hex-charm. Callers supply independent seeds for the two streams.
#pragma once
#include <stdint.h>

typedef struct { uint64_t m; uint16_t e; } ext;

static ext trig_input(uint64_t *seed, unsigned i) {
    const uint64_t j = UINT64_C(1) << 63;
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    unsigned band = (i >> 3) & 7;
    ext x = {*seed | j, 0};
    switch (band) {
    case 0: x.e = 0x3ffe; break;
    case 1: x.e = 0x3fff + *seed % 63; break;
    case 2: x.e = 0x3ffe - *seed % 36; break;
    case 3: x.e = 0x3fff - 34 - (*seed & 1); break;
    case 4: x.m = *seed & ~j; break;
    default:
        x.m = UINT64_C(0xc90fdaa22168c235) + (i >> 6) - 512;
        x.e = 0x3ffe + band - 5;
        break;
    }
    x.e |= (i & 4) << 13;
    return x;
}

static void emit(char *p, uint64_t v, int digits) {
    while (digits) {
        p[--digits] = "0123456789abcdef"[v & 15];
        v >>= 4;
    }
}
