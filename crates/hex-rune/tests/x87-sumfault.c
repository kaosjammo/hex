// Fault at a memory sum or its store with ST(0) live. Replace the inputs
// during repair so that replaying a completed load changes the answer.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define fail(n) ExitProcess(n)
#else
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
#define fail(n) _exit(n)
#endif

static unsigned char *pages;
static volatile unsigned count, width, store;
static volatile uintptr_t sum_ip, store_ip;
static volatile uint64_t initial, delta;
static unsigned char snapshot[31];

static void protect(int block) {
#ifdef _WIN32
    DWORD old;
    if (!VirtualProtect(pages + 4096, 4096, block ? PAGE_NOACCESS : PAGE_READWRITE, &old)) fail(51);
#else
    if (mprotect(pages + 4096, 4096, block ? PROT_NONE : PROT_READ|PROT_WRITE)) fail(51);
#endif
}

static void repair(const unsigned char *fx, uintptr_t pc, uintptr_t address, unsigned cf, int write) {
    if (++count != 1 || pc != (store ? store_ip : sum_ip)) fail(52);
    if (!cf || (unsigned)write != store || address != (uintptr_t)(pages + 4096)) fail(53);
    if (fx[4] != 0x80 || ((fx[3] >> 3) & 7) != 7) fail(54);
    memcpy(snapshot, fx, 5);
    memcpy(snapshot + 5, fx + 32, 10);
    memcpy(snapshot + 15, fx + 176, 16); // xmm1
    protect(0);
    initial = 0;
    // Write new data even for a partially exposed source or destination.
    // Change the original addend on a store fault too.
    uint64_t x = store ? 0 : delta;
    memcpy(pages + 4096 - width / 2, &x, width);
    delta = 0;
}

#ifdef _WIN32
static LONG CALLBACK handler(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = p->ContextRecord;
    repair((const unsigned char *)&c->FltSave, c->Rip, p->ExceptionRecord->ExceptionInformation[1],
           c->EFlags & 1, (int)p->ExceptionRecord->ExceptionInformation[0]);
    return EXCEPTION_CONTINUE_EXECUTION;
}
#else
static void handler(int sig, siginfo_t *info, void *ptr) {
    ucontext_t *c = ptr;
    if (sig != SIGSEGV) fail(55);
    greg_t *r = c->uc_mcontext.gregs;
    repair((const unsigned char *)c->uc_mcontext.fpregs, r[REG_RIP],
           (uintptr_t)info->si_addr, r[REG_EFL] & 1, (r[REG_ERR] >> 1) & 1);
}
#endif

static void probe(unsigned n) {
    unsigned op = n % 4;
    count = 0;
    width = op < 2 ? 4 : 8;
    store = (n >> 2) & 1;
    uint64_t one = op < 2 ? 0x3f800000 : UINT64_C(0x3ff0000000000000);
    uint64_t two = op < 2 ? 0x40000000 : UINT64_C(0x4000000000000000);
    uint64_t values[] = {one, 1, 0, one + 1};
    initial = one;
    delta = values[n / 8 % 4];
    unsigned char *edge = pages + 4096 - width / 2;
    memset(edge, 0x55, width);
    uint64_t out = 0, top;
    const volatile void *src = store ? (const volatile void *)&delta : edge;
    void *dst = store ? (void *)edge : &out;
    uint32_t mx = 0x1f84 | ((n / 32 % 4) << 13) | ((n / 128 % 2) << 6) | ((n / 256 % 2) << 15);
    uint32_t flags, reset = 0x1f80;
    unsigned char carry;
    protect(1);
#define RUN(load, mul, sum, save) __asm__ volatile( \
    "leaq 1f(%%rip),%%rax; movq %%rax,%[ip]; leaq 2f(%%rip),%%rax; movq %%rax,%[st]; " \
    "fninit; fld1; ldmxcsr %[mx]; stc; movq %[two],%%xmm0; " \
    load " %[x],%%xmm1; " mul " %%xmm0,%%xmm1; " \
    "1: " sum " (%[src]),%%xmm1; 2: " save " %%xmm1,(%[dst]); " \
    "setc %[carry]; stmxcsr %[flags]; fstpl %[top]; fninit; ldmxcsr %[reset]" \
    : [ip] "=m"(sum_ip), [st] "=m"(store_ip), [top] "=m"(top), \
      [flags] "=m"(flags), [carry] "=m"(carry) \
    : [x] "m"(initial), [two] "m"(two), [src] "r"(src), [dst] "r"(dst), \
      [mx] "m"(mx), [reset] "m"(reset) : "rax", "cc", "memory", "xmm0", "xmm1", "st")
    switch (op) {
    case 0: RUN("movss", "mulss", "addss", "movss"); break;
    case 1: RUN("movss", "mulss", "subss", "movss"); break;
    case 2: RUN("movsd", "mulsd", "addsd", "movsd"); break;
    default: RUN("movsd", "mulsd", "subsd", "movsd"); break;
    }
#undef RUN
    if (count != 1 || !carry || top != UINT64_C(0x3ff0000000000000)) fail(56);
    if (store) memcpy(&out, edge, width);
    printf("SUMFAULT %u %016llx %04x ", n, (unsigned long long)out, flags);
    for (unsigned i = 0; i < sizeof snapshot; ++i) printf("%02x", snapshot[i]);
    putchar('\n');
}

int main(void) {
#ifdef _WIN32
    pages = VirtualAlloc(NULL, 8192, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
    if (!pages || !AddVectoredExceptionHandler(1, handler)) return 50;
#else
    struct sigaction sa = {.sa_sigaction=handler, .sa_flags=SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    pages = mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_ANONYMOUS|MAP_PRIVATE, -1, 0);
    if (pages == MAP_FAILED || sigaction(SIGSEGV, &sa, NULL)) return 50;
#endif
    for (unsigned i = 0; i < 512; ++i) probe(i);
    return ferror(stdout);
}
