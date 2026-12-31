// A stand-alone cost experiment for CVTTSD2SI r32 with PE already set.
// Both paths are restricted to finite normal doubles well inside int32.
// Neither path is a replacement for the exceptional conversion handler.
#define _GNU_SOURCE
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef __aarch64__
#include <sched.h>
#include <stdlib.h>
#include <time.h>
#endif

enum { SIZE = 4096, REPEATS = 128 };
static uint64_t input[SIZE];
static uint64_t seed = UINT64_C(0xc34d2a3e0257a641);
static uint64_t random_word(void) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}

static int generate(unsigned percent) {
    unsigned small = 0;
    for (int i = 0; i < SIZE; ++i) {
        unsigned hit = random_word() % 100 < percent;
        small += hit;
        uint64_t exponent = (hit ? 1015 : 1023) + random_word() % 8;
        input[i] = (random_word() & UINT64_C(0x800fffffffffffff)) | (exponent << 52);
    }
    return small;
}

#ifdef __aarch64__
// Match the zero and overflow branches in RUNE v2 on this domain. Treat
// any unexpected NaN or overflow as an experiment failure. Hold the guard
// constant outside the loop, giving the proposed path its best case.
#define CONVERT "fcvtzs w10,d0\n adds w11,w10,#1\n b.vs 5f\n cbz w10,4f\n"
#define LOOP(name, load) \
static __attribute__((noinline)) uint32_t name(void) { \
    uint32_t result; \
    __asm__ volatile( \
        "mov %w[sum],wzr\n mov w12,%w[reps]\n" \
        "1: mov x5,%[data]\n mov w6,%w[len]\n" \
        ".p2align 5\n 2: " load CONVERT \
        "3: add %w[sum],%w[sum],w10\n subs w6,w6,#1\n b.ne 2b\n" \
        "subs w12,w12,#1\n b.ne 1b\n b 6f\n" \
        "4: fcmp d0,d0\n b.vc 3b\n 5: brk #1\n" \
        "7: mov w10,wzr\n b 3b\n 6:\n" \
        : [sum] "=&r"(result) \
        : [data] "r"(input), [len] "r"(SIZE), [reps] "r"(REPEATS), \
          [limit] "r"(UINT64_C(0x7fe0000000000000)) \
        : "x5","x6","x9","x10","x11","x12","v0","memory","cc"); \
    return result; \
}
#define CHECK "cmp %[limit],x9,lsl #1\n b.hi 7f\n"
LOOP(ordinary, "ldr d0,[x5],#8\n")
LOOP(resident, "ldr d0,[x5],#8\n fmov x9,d0\n" CHECK)
LOOP(memory, "ldr x9,[x5],#8\n" CHECK "fmov d0,x9\n")

static uint64_t ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return UINT64_C(1000000000) * t.tv_sec + t.tv_nsec;
}

int main(int argc, char **argv) {
    uint32_t (*const run[])(void) = {ordinary, resident, memory};
    const char *const names[] = {"ordinary","resident","memory"};
    const int cpu = argc == 2 ? atoi(argv[1]) : -1;
    const int order[][3] = {{0,1,2},{2,1,0},{1,2,0},{0,2,1},{2,0,1},{1,0,2}};
    for (int pct = 0; pct <= 100; pct += 10) {
        int count = generate(pct);
        for (int trial = 0; trial <= 12; ++trial) {
            for (int j = 0; j < 3; ++j) {
                const int k = order[trial % 6][j];
                if (cpu >= 0 && sched_getcpu() != cpu) return 2;
                uint64_t status = 16;
                __asm__ volatile("msr fpsr,%0" :: "r"(status) : "memory");
                uint64_t begin = ns();
                uint32_t sum = run[k]();
                uint64_t elapsed = ns() - begin;
                __asm__ volatile("mrs %0,fpsr" : "=r"(status) :: "memory");
                if (status != 16 || (cpu >= 0 && sched_getcpu() != cpu)) return 3;
                printf("%d,%d,%d,%d,%s,%" PRIu64 ",%08x\n",
                       cpu,pct,count,trial,names[k],elapsed,sum);
            }
        }
    }
    return ferror(stdout);
}
#else
int main(void) {
    for (int pct = 0; pct <= 100; pct += 10) {
        int count = generate(pct);
        uint32_t sum = 0;
        uint32_t saved, status, control = 0x1fa0;
        __asm__ volatile("stmxcsr %0; ldmxcsr %1" : "=m"(saved) : "m"(control) : "memory");
        for (int i = 0; i < SIZE; ++i) {
            int32_t value;
            __asm__ volatile("cvttsd2si %1,%0" : "=r"(value) : "m"(input[i]));
            sum += (uint32_t)value;
        }
        __asm__ volatile("stmxcsr %0; ldmxcsr %1" : "=m"(status) : "m"(saved) : "memory");
        if (status != control) return 2;
        printf("%d,%d,%08x\n",pct,count,sum*REPEATS);
    }
    return ferror(stdout);
}
#endif
