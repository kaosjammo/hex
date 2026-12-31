// One synchronous read fault per iteration with live ST(0). Check every
// returned value before measuring the next fault. Both Win64 paths use
// the same Linux signal-frame reference.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
static double now(void) {
    LARGE_INTEGER t, f;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return 1000.0 * t.QuadPart / f.QuadPart;
}
#else
#include <signal.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec * 1e-6;
}
#endif

enum { COUNT = 256 };
static volatile unsigned seen, restore;
static volatile uintptr_t fault_ip;

static void change(unsigned char *fx) {
    uint64_t m = (UINT64_C(1) << 63) | ((uint64_t)++seen << 32);
    memcpy(fx + 32, &m, 8);
}

#ifdef _WIN32
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    CONTEXT *c = p->ContextRecord;
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || c->Rip != fault_ip)
        return EXCEPTION_CONTINUE_SEARCH;
    c->Rip += 2;
    change((unsigned char *)&c->FltSave);
    if (restore) RtlRestoreContext(c, NULL);
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *arg) {
    ucontext_t *c = arg;
    if (sig != SIGSEGV || info->si_addr || (uintptr_t)c->uc_mcontext.gregs[REG_RIP] != fault_ip)
        _exit(3);
    c->uc_mcontext.gregs[REG_RIP] += 2;
    change((unsigned char *)c->uc_mcontext.fpregs);
}
#endif

int main(void) {
#ifdef _WIN32
    if (!AddVectoredExceptionHandler(1, handler)) return 2;
#else
    struct sigaction sa = {.sa_flags = SA_SIGINFO, .sa_sigaction = handler};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL)) return 2;
#endif
    for (unsigned trial = 0; trial < 6; ++trial) {
        for (unsigned mode = 0; mode < 2; ++mode) {
            restore = mode ^ (trial & 1);
            seen = 0;
            uint64_t sum = 0;
            uint16_t sw;
            double start = now();
            for (unsigned i = 1; i <= COUNT; ++i) {
                uint64_t bits;
                __asm__ volatile("lea 1f(%%rip),%%rax; mov %%rax,%0; fninit; fld1; xor %%eax,%%eax;"
                                 "1: .byte 0x8b,0x00; fnstsw %1; fstpl %2; fninit"
                                 : "=m"(fault_ip), "=m"(sw), "=m"(bits) : : "rax","cc","st","memory");
                if (seen != i || sw != 0x3800 ||
                    bits != (UINT64_C(0x3ff0000000000000) | ((uint64_t)i << 21))) return 4;
                sum += bits;
            }
            double elapsed = now() - start;
            printf("X87 %s trial=%u ms=%.4f result=%016llx sw=%04x\n",
                   restore ? "restoreContext" : "handlerReturn", trial, elapsed,
                   (unsigned long long)sum, sw);
        }
    }
    return ferror(stdout);
}
