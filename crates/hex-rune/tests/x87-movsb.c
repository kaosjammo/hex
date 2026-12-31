// Verify copy order, partial progress and live x87 state across REP MOVSB faults.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
#endif

static volatile uintptr_t instruction, fault;
static volatile unsigned seen, writing, direction, status;
#ifdef _WIN32
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    CONTEXT *ctx = p->ContextRecord;
    EXCEPTION_RECORD *rec = p->ExceptionRecord;
    if (rec->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || ctx->Rip != instruction)
        return EXCEPTION_CONTINUE_SEARCH;
    fault = rec->ExceptionInformation[1];
    writing = rec->ExceptionInformation[0];
    direction = (ctx->EFlags >> 10) & 1;
    status = ctx->FltSave.StatusWord;
    ctx->Rip += 2;
    ++seen;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *c = ptr;
    greg_t *r = c->uc_mcontext.gregs;
    if (sig != SIGSEGV || info->si_code != SEGV_ACCERR || (uintptr_t)r[REG_RIP] != instruction)
        _exit(3);
    fault = (uintptr_t)info->si_addr;
    writing = (r[REG_ERR] >> 1) & 1;
    direction = (r[REG_EFL] >> 10) & 1;
    status = c->uc_mcontext.fpregs->swd;
    r[REG_RIP] += 2;
    ++seen;
}
#endif

static unsigned cases, faults;
static int check(unsigned char *base, int src, int dst, unsigned n, int backwards,
                 unsigned completed, int store) {
    unsigned char expected[8192];
    for (unsigned i = 0; i < sizeof expected; ++i)
        expected[i] = base[i] = (unsigned char)(i * 13 + (i >> 8));
    int step = backwards ? -1 : 1;
    for (int i = 0; i < (int)completed; ++i)
        expected[dst + i*step] = expected[src + i*step];
    unsigned char *s = base + src, *d = base + dst;
    size_t count = n;
    uint64_t one;
    seen = 0;
#define COPY(df) __asm__ volatile( \
    "fninit; fld1; lea 1f(%%rip),%%rax; mov %%rax,%3; " df "; 1: rep movsb; cld; fstpl %4; fninit" \
    : "+S"(s), "+D"(d), "+c"(count), "=m"(instruction), "=m"(one) : : "rax","memory","cc","st")
    if (backwards) COPY("std"); else COPY("cld");
#undef COPY
    int delta = (int)completed * step;
    if (s != base + src + delta || d != base + dst + delta || count != n - completed ||
        seen != (n != completed) || one != UINT64_C(0x3ff0000000000000) ||
        memcmp(base, expected, sizeof expected) ||
        (seen && (writing != (unsigned)store || direction != (unsigned)backwards ||
                  fault != (uintptr_t)(store ? d : s) || status != 0x3800))) {
        fprintf(stderr, "copy %d %d n=%u step=%d completed=%u remaining=%zu seen=%u "
                "write=%u df=%u sw=%04x\n", src, dst, n, step, completed, count,
                seen, writing, direction, status);
        return 0;
    }
    ++cases;
    faults += seen;
    return 1;
}

int main(void) {
#ifdef _WIN32
    unsigned char *area = VirtualAlloc(NULL, 16384, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    DWORD old;
    if (!area || !VirtualProtect(area + 4096, 8192, PAGE_READWRITE, &old) ||
        !AddVectoredExceptionHandler(1, handler)) return 2;
#else
    struct sigaction sa = {.sa_flags = SA_SIGINFO, .sa_sigaction = handler};
    unsigned char *area = mmap(NULL, 16384, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED || sysconf(_SC_PAGESIZE) != 4096 ||
        mprotect(area + 4096, 8192, PROT_READ | PROT_WRITE) || sigaction(SIGSEGV, &sa, NULL))
        return 2;
#endif
    unsigned char *base = area + 4096;
    for (int back = 0; back <= 1; ++back) {
        for (int gap = -32; gap <= 32; ++gap)
            for (unsigned n = 0; n <= 65; ++n)
                if (!check(base, 4096 - 7, 4096 - 7 + gap, n, back, n, 0)) return 4;
        for (int store = 0; store <= 1; ++store) {
            for (int done = 0; done <= 64; ++done) {
                int edge = back ? done - 1 : 8192 - done;
                int other = 4096 + (done % 31) - 15;
                if (!check(base, store ? other : edge, store ? edge : other,
                           65, back, done, store)) return 5;
            }
        }
    }
    printf("MOVSB PASS %u copies, %u faults\n", cases, faults);
    return 0;
}
