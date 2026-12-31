// Exercise each MMX conversion with both register and memory inputs.
// Compare status, physical aliases, the XMM destination and SIMD exceptions.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define fail(n) ExitProcess(n)
#else
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#define fail(n) _exit(n)
#endif

static volatile uintptr_t start, finish;
static volatile unsigned fault, at_mx, at_sw, at_tags;

static uintptr_t skip(uintptr_t ip, unsigned reason, const unsigned char *fx) {
    if (ip != start || fault || finish - ip > 5) fail(61);
    fault = reason;
    at_sw = fx[2] | fx[3] << 8;
    at_tags = fx[4];
    at_mx = fx[24] | fx[25] << 8;
    return finish;
}

#ifdef _WIN32
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    CONTEXT *ctx = p->ContextRecord;
    unsigned reason;
    switch (p->ExceptionRecord->ExceptionCode) {
    case EXCEPTION_FLT_DIVIDE_BY_ZERO: reason = 1; break;
    case EXCEPTION_FLT_INVALID_OPERATION: reason = 2; break;
    case EXCEPTION_FLT_INEXACT_RESULT: reason = 3; break;
    case EXCEPTION_ACCESS_VIOLATION: reason = 4; break;
    default: return EXCEPTION_CONTINUE_SEARCH;
    }
    ctx->Rip = skip(ctx->Rip, reason, (const unsigned char *)&ctx->FltSave);
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *arg) {
    ucontext_t *c = arg;
    unsigned reason = sig == SIGSEGV ? 4 : info->si_code == FPE_FLTDIV ? 1 :
                      info->si_code == FPE_FLTINV ? 2 : info->si_code == FPE_FLTRES ? 3 : 0;
    if (!reason) fail(62);
    c->uc_mcontext.gregs[REG_RIP] = skip(c->uc_mcontext.gregs[REG_RIP], reason,
                                         (const unsigned char *)c->uc_mcontext.fpregs);
}
#endif

static void probe(unsigned number, unsigned op, unsigned index, unsigned mode) {
    // Separate raw bit patterns avoid host casts, including for signalling NaNs.
    static const uint32_t singles[] = {
        0, 0x80000000, 1, 0x80000001, 0x7fffff, 0x80800000, 0x3f000000, 0xbf000000,
        0x3fc00000, 0xbfc00000, 0x40200000, 0xc0200000, 0x3f800001, 0xbf7fffff,
        0x4effffff, 0x4f000000, 0xcf000000, 0xcf000001, 0x7fc00001, 0x7f800001,
        0x7f800000, 0xff800000, 0x7f7fffff, 0xffc00000, 0x01000001, 0xfeffffff,
        0x7fffffff, 0x80000001, 0x99999999, 0x12345678, 0x42e00000, 0xc2e00000
    };
    static const uint64_t doubles[] = {
        0, 1ULL<<63, 1, (1ULL<<63)+1, (1ULL<<52)-1, 0x8010000000000000,
        0x3fe0000000000000, 0xbfe0000000000000, 0x3ff8000000000000, 0xbff8000000000000,
        0x4004000000000000, 0xc004000000000000, 0x3ff0000000000001, 0xbfefffffffffffff,
        0x41dfffffffc00000, 0x41dfffffffd00000, 0x41dfffffffe00000, 0x41dfffffffffffff,
        0x41e0000000000000, 0xc1e0000000000000, 0xc1e0000000000001, 0xc1e0000000100000,
        0xc1e0000000180000, 0xc1e0000000200000, 0x7ff8000000000001, 0x7ff0000000000001,
        0x7ff0000000000000, 0xfff0000000000000, 0x7fefffffffffffff, 0xfff8000000000000,
        0x401c000000000000, 0xc01c000000000000
    };
    unsigned a = index & 31, b = (index >> 5) & 31;
    uint64_t pair = singles[a] | (uint64_t)singles[b] << 32;
    uint64_t x[3] __attribute__((aligned(16))) = {
        op >= 8 ? doubles[a] : pair, op >= 8 ? doubles[b] : 0xdeadbeefcafef00d, 0
    };
    const void *source = mode == 6 || mode == 7 ? NULL :
                         mode == 5 ? (const unsigned char *)x + 1 : (const void *)x;
    uint16_t env[54] = {0}, saved[54];
    unsigned top = (index + (index >> 5)) & 7;
    env[0] = 0x037f ^ ((3 - (index >> 10 & 3)) << 10);
    env[2] = (top << 11) | 0x4300;
    env[4] = (index & 8) ? 0xffff : 0x30c3;
    if (mode == 4 || mode == 7) {
        env[0] &= ~4;
        env[2] |= 0x8084;
    }
    for (unsigned j = 0; j < 8; ++j) {
        unsigned slot = (j + top) & 7;
        uint64_t payload = slot == 5 && op < 4 ? pair : 0x8000000000000000ULL + slot;
        memcpy(env + 14 + 5*j, &payload, 8);
        env[18 + 5*j] = 0x4001 + slot;
    }
    uint32_t mx = 0x1f80 | ((index >> 10 & 3) << 13) |
                  ((index >> 12 & 1) << 6) | ((index >> 13 & 1) << 15);
    if (mode == 1 || mode == 3) mx &= ~0x80;
    if (mode == 2 || mode == 3) mx &= ~0x1000;
    if (index & 16) mx |= 4;
    uint32_t out_mx, reset = 0x1f80;
    uint64_t lane[2];
    fault = at_mx = at_sw = at_tags = 0;
#define RUN(opcode) __asm__ volatile( \
    "fninit; frstor %[env]; movdqu %[x],%%xmm2; ldmxcsr %[mx]; " \
    "lea 1f(%%rip),%%rax; mov %%rax,%[start]; lea 2f(%%rip),%%rax; mov %%rax,%[finish]; " \
    "1: " opcode "; 2: stmxcsr %[out_mx]; movdqu %%xmm2,%[lane]; fnsave %[saved]; ldmxcsr %[reset]" \
    : [start] "=m"(start), [finish] "=m"(finish), [saved] "=m"(saved), \
      [lane] "=m"(lane), [out_mx] "=m"(out_mx) \
    : [env] "m"(env), [x] "m"(x), [mx] "m"(mx), [reset] "m"(reset), [src] "r"(source) \
    : "rax", "memory", "st", "mm5", "xmm2")
    switch (op) {
    case 0: RUN("cvtpi2ps %%mm5,%%xmm2"); break;
    case 1: RUN("cvtpi2ps (%[src]),%%xmm2"); break;
    case 2: RUN("cvtpi2pd %%mm5,%%xmm2"); break;
    case 3: RUN("cvtpi2pd (%[src]),%%xmm2"); break;
    case 4: RUN("cvtps2pi %%xmm2,%%mm5"); break;
    case 5: RUN("cvtps2pi (%[src]),%%mm5"); break;
    case 6: RUN("cvttps2pi %%xmm2,%%mm5"); break;
    case 7: RUN("cvttps2pi (%[src]),%%mm5"); break;
    case 8: RUN("cvtpd2pi %%xmm2,%%mm5"); break;
    case 9: RUN("cvtpd2pi (%[src]),%%mm5"); break;
    case 10: RUN("cvttpd2pi %%xmm2,%%mm5"); break;
    default: RUN("cvttpd2pi (%[src]),%%mm5"); break;
    }
#undef RUN
    unsigned char image[106];
    for (unsigned j = 0; j < 3; ++j) memcpy(image + 2*j, saved + 2*j, 2);
    memcpy(image + 6, saved + 14, 80);
    memcpy(image + 86, lane, 16);
    memcpy(image + 102, &out_mx, 4);
    char hex[213];
    const char *digits = "0123456789abcdef";
    for (unsigned j = 0; j < sizeof image; ++j) {
        hex[j*2] = digits[image[j] >> 4];
        hex[j*2+1] = digits[image[j] & 15];
    }
    hex[212] = 0;
    printf("CONVERT %u %u %u %u %u %04x%04x%02x %s\n", number, op, mode, index,
           fault, at_mx, at_sw, at_tags, hex);
}

// Make the old zero fact observable. A scalar add of zero must preserve
// the upper lanes populated between PXOR and the add.
static void check_upper_lanes(void) {
    uint64_t x = 0x0000000700000003ULL, y[2];
#define CHAIN(op, low, high, error) do { \
    __asm__ volatile("fninit; movq %[x],%%mm5; pxor %%xmm0,%%xmm0; pxor %%xmm2,%%xmm2; " \
                     op "; movdqu %%xmm2,%[y]; emms" \
                     : [y] "=m"(y) : [x] "m"(x) : "memory", "xmm2", "xmm0", "mm5"); \
    if (y[0] != (low) || y[1] != (high)) fail(error); \
} while (0)
    CHAIN("cvtpi2pd %%mm5,%%xmm2; addsd %%xmm0,%%xmm2", 0x4008000000000000ULL, 0x401c000000000000ULL, 63);
    CHAIN("cvtpi2ps %%mm5,%%xmm2; addss %%xmm0,%%xmm2", 0x40e0000040400000ULL, 0, 64);
    CHAIN("cvtpi2pd %[x],%%xmm2; addsd %%xmm0,%%xmm2", 0x4008000000000000ULL, 0x401c000000000000ULL, 65);
    CHAIN("cvtpi2ps %[x],%%xmm2; addss %%xmm0,%%xmm2", 0x40e0000040400000ULL, 0, 66);
    CHAIN("movq2dq %%mm5,%%xmm2; addss %%xmm0,%%xmm2", x, 0, 67);
#undef CHAIN
}

int main(void) {
    check_upper_lanes();
#ifdef _WIN32
    if (!AddVectoredExceptionHandler(1, handler)) return 60;
#else
    struct sigaction sa = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGFPE, &sa, NULL) || sigaction(SIGSEGV, &sa, NULL)) return 60;
#endif
    unsigned n = 0;
    for (unsigned op = 0; op < 12; ++op) {
        for (unsigned i = 0; i < 16384; i += 1)
            probe(n++, op, i, 0);
        for (unsigned mode = 1; mode <= 7; ++mode)
            for (unsigned i = 0; i < 32; ++i)
                probe(n++, op, i | (8 << 5) | ((i & 15) << 10), mode);
    }
    return ferror(stdout);
}
