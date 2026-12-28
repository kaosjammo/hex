// Win64 x86-64, SSE2. All integer mixing wraps modulo 2^64.
#include <windows.h>
#include <emmintrin.h>
#include <inttypes.h>
#include <stdio.h>

#define EXPECTED UINT64_C(0x56f5426b3e76adb9)
enum { rounds = 1 << 20 };

static uint64_t rotate(uint64_t x, unsigned n) {
    return (x << n) | (x >> (64 - n));
}

static uint64_t mix(uint64_t x, uint64_t i) {
    return rotate(x, 7) + i;
}

static uint64_t scale(uint64_t x, uint64_t i) {
    return (x ^ i) * 17;
}

// Force a runtime target load even under optimisation.
typedef uint64_t (*operation)(uint64_t, uint64_t);
static operation volatile dispatch[] = {mix, scale};

static uint64_t run(uint64_t x) {
    for (uint64_t i = 0; i < 2 * rounds; ++i) {
        if (x & 1)
            x = rotate(x ^ i, 13) * 33;
        else
            x = rotate(x + i, 29) ^ UINT64_C(0x9e3779b9);
    }
    for (uint64_t i = 0; i < rounds; ++i)
        x = dispatch[(x >> 32) & 1](x, i);

    // Both lanes and the scalar sum are exact multiples of 1/4.
    __m128d lanes = _mm_set_pd(2.0, 1.0);
    __m128d total = _mm_setzero_pd();
    for (unsigned i = 0; i < rounds; ++i) {
        lanes = _mm_add_pd(lanes, _mm_set_pd(0.75, 0.25));
        total = _mm_add_sd(total, lanes);
    }
    double out[2];
    _mm_storeu_pd(out, _mm_mul_pd(lanes, _mm_set1_pd(4.0)));
    return x ^ ((uint64_t)out[0] << 32) ^ (uint64_t)out[1]
             ^ (uint64_t)(_mm_cvtsd_f64(total) * 4.0);
}

int main(void) {
    LARGE_INTEGER hz, start, end;
    volatile uint64_t seed = UINT64_C(0x0123456789abcdef);
    if (!QueryPerformanceFrequency(&hz) || hz.QuadPart <= 0 ||
        !QueryPerformanceCounter(&start))
        return 2;
    volatile uint64_t checksum = run(seed);
    if (!QueryPerformanceCounter(&end) || end.QuadPart <= start.QuadPart)
        return 2;
    double ms = 1000.0 * (end.QuadPart - start.QuadPart) / hz.QuadPart;
    printf("checksum=%016" PRIx64 " elapsed_ms=%.6f\n", checksum, ms);
    return checksum == EXPECTED ? 0 : 1;
}
